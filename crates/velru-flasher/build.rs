fn main() {
    let config = slint_build::CompilerConfiguration::new().with_style("fluent".into());
    slint_build::compile_with_config("ui/flasher.slint", config)
        .expect("Failed to compile Velru Flasher Slint UI");
}
