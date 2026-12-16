"""Check the small VM's branded splash and synthetic stage changes."""
from pathlib import Path
import sys

from PIL import Image, ImageChops

stages = []
dots = set()
for frame in sorted(Path(sys.argv[1]).glob("frame*.ppm"), key=lambda p: int(p.stem[5:])):
    with Image.open(frame) as image:
        x, y = image.width // 2, image.height // 2
        background = image.getpixel((0, 0))
        if max(abs(c - target) for c, target in zip(background, (16, 33, 39))) > 3:
            continue

        def bounds(top, bottom):
            crop = image.crop((x - 256, y + top, x + 256, y + bottom))
            return ImageChops.difference(crop, Image.new("RGB", crop.size, background)).getbbox()

        if bounds(-140, 25) != (181, 5, 330, 157):
            continue
        status = bounds(75, 119)
        if not status:
            continue
        # The three baked text images have distinct widths at native resolution.
        stage = {204: "USB", 347: "RAM", 144: "desktop"}.get(status[2] - status[0])
        if stage and (not stages or stage != stages[-1]):
            print(frame.name, stage)
            stages.append(stage)
        dots.add(image.crop((x - 25, y + 49, x + 25, y + 59)).tobytes())

if stages != ["USB", "RAM", "desktop"] or len(dots) < 2:
    sys.exit("Missing splash, stage transition or dot animation. Inspect the PPM captures.")
print("Verified logo, three stage labels and changing activity dots.")
