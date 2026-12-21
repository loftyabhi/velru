use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;

use slint::platform::software_renderer::{
    MinimalSoftwareWindow, PremultipliedRgbaColor, RepaintBufferType,
};
use slint::platform::Platform;
use slint::{ComponentHandle, PhysicalSize};
use velru_core::catalogue::{assess_compatibility, embedded_fixture_catalogue, CatalogueFreshness};
use velru_core::download::JobRecord;
use velru_core::error::VelruError;
use velru_core::handoff::BootPlan;
use velru_core::library::ReconcileOutcome;
use velru_core::model::{
    Architecture, BootMode, DoctorReport, FirmwareMode, Inventory, MemoryInfo,
    NetworkStatusSummary, PreflightReport, SecureBootState, StatusReport,
};
use velru_core::verification::ImageReceipt;
use velru_ui::backend::{SystemSnapshot, VelruBackend};
use velru_ui::{AppController, AppLogic, AppWindow, Theme};

struct RenderStubBackend;

impl VelruBackend for RenderStubBackend {
    fn snapshot(&self) -> Result<SystemSnapshot, VelruError> {
        let inventory = Inventory {
            architecture: Architecture::X86_64,
            firmware: FirmwareMode::Uefi,
            secure_boot: SecureBootState::Enabled,
            boot_mode: BootMode::Normal,
            memory: MemoryInfo {
                total_kib: 16 * 1024 * 1024,
                available_kib: 12 * 1024 * 1024,
            },
            mounts: Vec::new(),
            swaps: Vec::new(),
            mdstat_arrays: Vec::new(),
            blocks: Vec::new(),
            live_medium: None,
            observed_markers: Vec::new(),
            kernel_release: "6.12.0-test".to_string(),
            cmdline: "quiet".to_string(),
        };
        // Optional visual regression run against the real signed response.
        let (freshness, releases) = if let Some(path) = std::env::var_os("VELRU_WORKER_RESPONSE") {
            let (_, m) =
                velru_core::catalogue::live::verify(&std::fs::read(path).unwrap()).unwrap();
            (
                CatalogueFreshness::Live {
                    catalogue_version: m.catalogue_version,
                    expires_at_unix: m.expires_at_unix,
                },
                m.releases,
            )
        } else {
            (
                CatalogueFreshness::EmbeddedBaseline,
                embedded_fixture_catalogue(),
            )
        };
        let catalogue = releases
            .into_iter()
            .map(|r| {
                let c = assess_compatibility(&inventory, &r);
                (r, c)
            })
            .collect();
        let status = StatusReport {
            schema_version: 1,
            architecture: Architecture::X86_64,
            firmware: FirmwareMode::Uefi,
            secure_boot: SecureBootState::Enabled,
            boot_mode: BootMode::Normal,
            memory: inventory.memory,
            preflight: PreflightReport {
                safe_to_operate: true,
                active_swaps: 0,
                active_md_arrays: 0,
                unexpected_mounts: Vec::new(),
                findings: Vec::new(),
            },
            verified_usb: None,
            usb_mountpoint: None,
            usb_error: None,
        };
        Ok(SystemSnapshot {
            doctor: DoctorReport {
                schema_version: 1,
                kernel_release: "6.12.0-test".to_string(),
                redacted_cmdline: "quiet".to_string(),
                status,
                block_summaries: Vec::new(),
                mount_summaries: Vec::new(),
            },
            catalogue_freshness: freshness,
            catalogue,
            helper_connected: false,
            recovery: None,
            jobs: Vec::new(),
            queue: Default::default(),
            library: Vec::new(),
            ventoy_status: None,
            network: None,
            notice: None,
        })
    }
    fn reconcile_usb(&self) -> Result<ReconcileOutcome, VelruError> {
        unreachable!()
    }
    fn verify_image(&self, _image_id: &str) -> Result<ImageReceipt, VelruError> {
        unreachable!()
    }
    fn prepare_boot_plan(&self, _id: &str, _exp: bool) -> Result<BootPlan, VelruError> {
        unreachable!()
    }
    fn confirm_reboot(&self, _id: &str, _dry: bool) -> Result<BootPlan, VelruError> {
        unreachable!()
    }
    fn transfer_embedded_release(
        &self,
        _release_id: &str,
        _resume_job_id: Option<&str>,
    ) -> Result<(JobRecord, ImageReceipt), VelruError> {
        unreachable!()
    }
    fn import_custom_url(
        &self,
        _url: &str,
        _expected_sha256: Option<&str>,
        _ack: bool,
    ) -> Result<(JobRecord, ImageReceipt), VelruError> {
        unreachable!()
    }
    fn list_local_isos(&self) -> Result<Vec<String>, VelruError> {
        unreachable!()
    }
    fn import_local_iso(
        &self,
        _managed_rel_path: &str,
        _expected_sha256: Option<&str>,
        _ack: bool,
    ) -> Result<(JobRecord, ImageReceipt), VelruError> {
        unreachable!()
    }
    fn cancel_job(&self, _job_id: &str) -> Result<JobRecord, VelruError> {
        unreachable!()
    }
    fn transfer_progress(&self) -> Result<u64, VelruError> {
        unreachable!()
    }
    fn pause_active_transfer(&self) -> Result<(), VelruError> {
        unreachable!()
    }
    fn network_status(&self) -> Result<NetworkStatusSummary, VelruError> {
        unreachable!()
    }
    fn connect_wifi(&self, _ssid: &str, _passphrase: String) -> Result<(), VelruError> {
        unreachable!()
    }
    fn disconnect_wifi_or_offline(&self) -> Result<(), VelruError> {
        unreachable!()
    }
    fn apply_keyboard_layout(&self, _label: &str) -> Result<String, VelruError> {
        unreachable!()
    }
}

struct OffscreenPlatform {
    window: Rc<MinimalSoftwareWindow>,
}

impl Platform for OffscreenPlatform {
    fn create_window_adapter(
        &self,
    ) -> Result<Rc<dyn slint::platform::WindowAdapter>, slint::PlatformError> {
        Ok(self.window.clone())
    }
}

fn write_ppm(path: &Path, width: u32, height: u32, buf: &[PremultipliedRgbaColor]) {
    let mut bytes = Vec::with_capacity(32 + (width * height * 3) as usize);
    let header = format!("P6\n{width} {height}\n255\n");
    bytes.extend_from_slice(header.as_bytes());
    for px in buf {
        bytes.push(px.red);
        bytes.push(px.green);
        bytes.push(px.blue);
    }
    std::fs::write(path, bytes).expect("write ppm screenshot");
}

#[test]
fn software_renderer_light_dark_1024x768_and_1366x768() {
    let sw_window = MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer);
    let platform = Box::new(OffscreenPlatform {
        window: sw_window.clone(),
    });
    slint::platform::set_platform(platform).expect("set offscreen software platform");

    let app = AppWindow::new().expect("AppWindow");
    let _ctrl = AppController::attach(&app, Arc::new(RenderStubBackend)).expect("attach");
    app.show().expect("show");

    let logic = app.global::<AppLogic>();
    let theme = app.global::<Theme>();

    let out_dir = std::env::var_os("VELRU_UI_SCREENSHOT_DIR").map(std::path::PathBuf::from);
    if let Some(ref d) = out_dir {
        std::fs::create_dir_all(d).expect("mkdir screenshots");
    }

    // Navigate to Catalogue in Advanced mode so cards, badges, sidebar, and statusbar all render
    logic.invoke_navigate("catalogue".into());
    logic.invoke_set_mode("Advanced".into());

    let cases = [
        (1024u32, 768u32, false, "catalogue_1024x768_light.ppm"),
        (1366u32, 768u32, false, "catalogue_1366x768_light.ppm"),
        (1366u32, 768u32, true, "catalogue_1366x768_dark.ppm"),
    ];

    for (w, h, dark, fname) in cases {
        if theme.get_dark() != dark {
            logic.invoke_toggle_theme();
        }
        sw_window.set_size(PhysicalSize::new(w, h));
        slint::platform::update_timers_and_animations();

        let pixels: RefCell<Vec<PremultipliedRgbaColor>> =
            RefCell::new(vec![PremultipliedRgbaColor::default(); (w * h) as usize]);
        let rendered = sw_window.draw_if_needed(|renderer| {
            let mut buf = pixels.borrow_mut();
            renderer.render(&mut buf, w as usize);
        });
        assert!(rendered, "expected frame render for {fname}");

        let buf = pixels.borrow();
        // Verify non-blank UI: distinct colors exist across window (header/sidebar/panel/cards)
        let first = buf[0];
        let distinct_count = buf
            .iter()
            .filter(|p| (p.red, p.green, p.blue) != (first.red, first.green, first.blue))
            .count();
        assert!(
            distinct_count > 10_000,
            "rendered UI for {fname} appeared too uniform ({distinct_count} non-bg pixels)"
        );

        // Verify background region near lower-right panel area tracks Light (#f4f6f7) vs Dark (#151c20)
        let mid_px = buf[(h as usize / 2) * (w as usize) + (w as usize - 10)];
        let luma = (mid_px.red as u32) + (mid_px.green as u32) + (mid_px.blue as u32);
        if dark {
            assert!(
                luma < 180,
                "expected dark background luma for {fname}, got {luma}"
            );
        } else {
            assert!(
                luma > 600,
                "expected light background luma for {fname}, got {luma}"
            );
        }

        if let Some(ref d) = out_dir {
            write_ppm(&d.join(fname), w, h, &buf);
        }
    }

    if let Some(ref d) = out_dir {
        let data = app.global::<velru_ui::AppData>();
        logic.invoke_open_local_import_modal();
        data.set_windows_import(true);
        data.set_live_helper(true);
        data.set_windows_online(true);
        data.set_modal_title("Windows installation media".into());
        data.set_modal_body(
            "Official Microsoft links expire. Use a fresh link for each download.".into(),
        );
        data.set_network_state("Ethernet".into());
        data.set_modal_input("imports/Windows11.iso".into());
        data.set_usb_candidates(slint::ModelRc::new(slint::VecModel::from(vec![
            "imports/Windows11.iso".into(),
        ])));
        sw_window.set_size(PhysicalSize::new(1024, 768));
        slint::platform::update_timers_and_animations();
        let mut buf = vec![PremultipliedRgbaColor::default(); 1024 * 768];
        sw_window.draw_if_needed(|renderer| {
            renderer.render(&mut buf, 1024);
        });
        write_ppm(&d.join("windows.ppm"), 1024, 768, &buf);
        data.set_windows_online(false);
        logic.invoke_close_modal();
        data.set_live_helper(false);
    }
    // Verify cancel-job modal stays compact vertically (does not stretch to top/bottom margins).
    logic.invoke_navigate("library".into());
    logic.invoke_open_cancel_modal();
    sw_window.set_size(PhysicalSize::new(1024, 768));
    slint::platform::update_timers_and_animations();
    let mut modal_buf = vec![PremultipliedRgbaColor::default(); 1024 * 768];
    sw_window.draw_if_needed(|renderer| {
        renderer.render(&mut modal_buf, 1024);
    });
    let top_center = modal_buf[4 * 1024 + 512];
    let center_px = modal_buf[384 * 1024 + 512];
    assert!(
        (top_center.red, top_center.green, top_center.blue)
            != (center_px.red, center_px.green, center_px.blue),
        "modal card should remain compact vertically rather than stretching into top backdrop margin"
    );
    logic.invoke_close_modal();

    // Also render Diagnostics & Library & Setup for optional screenshot inspection
    if let Some(ref d) = out_dir {
        if theme.get_dark() {
            logic.invoke_toggle_theme();
        }
        for page in ["setup", "library", "diagnostics", "settings"] {
            logic.invoke_navigate(page.into());
            sw_window.set_size(PhysicalSize::new(1366, 768));
            slint::platform::update_timers_and_animations();
            let mut buf = vec![PremultipliedRgbaColor::default(); 1366 * 768];
            sw_window.draw_if_needed(|renderer| {
                renderer.render(&mut buf, 1366);
            });
            write_ppm(
                &d.join(format!("{page}_1366x768_light.ppm")),
                1366,
                768,
                &buf,
            );
        }
        for dark in [false, true] {
            if theme.get_dark() != dark {
                logic.invoke_toggle_theme();
            }
            logic.invoke_navigate("handoff".into());
            let data = app.global::<velru_ui::AppData>();
            data.set_handoff_name("Fedora Workstation".into());
            data.set_handoff_version("44".into());
            data.set_handoff_mark_kind("fedora".into());
            data.set_handoff_mark_text("F".into());
            data.set_handoff_menu_file("Fedora-Workstation-Live-44-1.7.x86_64.iso".into());
            data.set_verify_badge_label("Publisher verified".into());
            data.set_handoff_eligible(true);
            sw_window.set_size(PhysicalSize::new(1024, 768));
            slint::platform::update_timers_and_animations();
            let mut buf = vec![PremultipliedRgbaColor::default(); 1024 * 768];
            sw_window.draw_if_needed(|renderer| {
                renderer.render(&mut buf, 1024);
            });
            write_ppm(&d.join(format!("handoff-{dark}.ppm")), 1024, 768, &buf);
        }
    }
}
