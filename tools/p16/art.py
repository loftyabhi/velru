"""Regenerate Velru boot assets using python3-cairo and DejaVu Sans."""
from pathlib import Path
import math
import cairo

root = Path(__file__).resolve().parents[2] / 'live/branding'
ink = '102127'
mint = '83e0c7'
white = 'f4fbfb'


def color(hexcode, alpha=1):
    ctx.set_source_rgba(*(int(hexcode[i:i+2], 16)/255 for i in (0,2,4)), alpha)


def canvas(width, height):
    global surface, ctx
    surface = cairo.ImageSurface(cairo.FORMAT_ARGB32, width, height)
    ctx = cairo.Context(surface)


def save(name):
    surface.write_to_png(str(root / (name + '.png')))


def label(text, x, y, size, fill, bold=False, center=False):
    ctx.select_font_face("DejaVu Sans", cairo.FONT_SLANT_NORMAL,
                         cairo.FONT_WEIGHT_BOLD if bold else cairo.FONT_WEIGHT_NORMAL)
    ctx.set_font_size(size)
    color(fill)
    ctx.move_to(x - (ctx.text_extents(text).width/2 if center else 0), y)
    ctx.show_text(text)


def logo(x, y, scale):
    # Same 18:15 outline as ui/icons/velru-logo.svg.
    ctx.save()
    ctx.translate(x, y)
    ctx.scale(scale, scale)
    for fill, points in [(mint, [(0,0),(5,0),(9,9),(9,15)]),
                         ('50bfae', [(9,9),(13,0),(18,0),(9,15)])]:
        color(fill)
        for p in points:
            ctx.line_to(*p)
        ctx.close_path()
        ctx.fill()
    ctx.restore()


canvas(1024,768)
color(ink)
ctx.paint()
glow = cairo.RadialGradient(934,30,5,934,30,685)
glow.add_color_stop_rgba(0,0.08,0.45,0.4,0.52)
glow.add_color_stop_rgba(1,0.08,0.45,0.4,0)
ctx.set_source(glow)
ctx.paint()
ctx.set_line_width(1)
for n in range(30):
    color(mint,0.16-n*0.004)
    ctx.move_to(390+17*n,-5)
    ctx.curve_to(700+14*n,290-9*n,740+3*n,-80+16*n,1030,205+14*n)
    ctx.stroke()
logo(84,82,2.8)
label("Velru",150,122,48,white,True)
label("USB   /   STARTUP",86,177,14,mint,True)
for y in (211,600):
    color('365155')
    ctx.rectangle(86,y,852,1)
    ctx.fill()
label("Use the arrow keys to choose an entry. Press Enter to start.",86,648,17,'c2d6d8')
save('menu/boot')
canvas(12,12)
color(mint)
ctx.paint()
save('menu/pick_c')
canvas(300,165)
logo(96,5,6)
label('Velru',150,156,51,white,True,True)
save('plymouth/brand')
for key, text in [('start','Preparing your USB'), ('ram','Preparing the live system in RAM'),
                  ('desktop','Starting Velru'), ('hint','Esc   /   Show boot details')]:
    canvas(512,44)
    label(text,256,30,16 if key=='hint' else 21,'b5cdcf' if key=='hint' else white,False,True)
    save('plymouth/'+key)
canvas(10,10)
color(mint)
ctx.arc(5,5,5,0,2*math.pi)
ctx.fill()
save('plymouth/dot')

canvas(640,480)
color(ink)
ctx.paint()
logo(34,40,3)
label("Velru",104,82,44,white,True)
label("USB   /   STARTUP",37,115,13,mint,True)
save("menu/bios")
