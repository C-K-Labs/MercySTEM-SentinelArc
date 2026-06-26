"""
Redesign ONLY slide 13 (DoS Demonstration) into a visual explainer of HOW a
DoS attack works (no video), in the deck's light infographic style, and write
its speaker notes. No other slide is touched.

    py update_slide13.py [input.pptx] [output.pptx]

Default in/out = screenshots/CybersecurityVersion3.pptx (in place).
"""
import sys

from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR

import add_presentation_slides as A

MAIN = A.MAIN
INPUT = sys.argv[1] if len(sys.argv) > 1 else MAIN
OUTPUT = sys.argv[2] if len(sys.argv) > 2 else INPUT

NOTES = (
    "So how does a denial-of-service attack actually work. The idea is simple: "
    "overwhelm the target with sheer volume, not a clever exploit. A single attacker "
    "machine opens hundreds of connections at once and floods the target with "
    "requests, using outbound connections that slip past the firewall. The flood "
    "arrives in six forms at the same time: HTTP, TCP, SMB, ICMP, UDP, and "
    "connection-hold. The target's CPU, memory, and connection table fill up faster "
    "than they can clear, so it stalls, and legitimate users' requests are dropped "
    "or time out. That is the threat: enough traffic, and service is denied."
)


def node(slide, l, t, w, h, fill, head, head_c, sub=None, sub_c=None, border=None):
    box = A.rect(slide, l, t, w, h, fill, line=border, line_w=1.5,
                 shape=MSO_SHAPE.ROUNDED_RECTANGLE)
    box.adjustments[0] = 0.08
    A.text(slide, l + 0.1, t + 0.16, w - 0.2, 0.4,
           [[(head, A.HEAD_FONT, 14, head_c, True, False)]], align=PP_ALIGN.CENTER)
    if sub:
        A.text(slide, l + 0.1, t + 0.56, w - 0.2, 0.3,
               [[(sub, A.BODY_FONT, 10, sub_c, False, False)]], align=PP_ALIGN.CENTER)
    return box


def build(slide):
    A.clear_all(slide)
    A.light_bg(slide)
    A.header(slide, "How a DoS Attack Works",
             "Overwhelming a target with sheer volume, not a clever exploit")

    by, bh = 1.55, 1.4
    # attacker
    node(slide, 0.4, by, 2.5, bh, A.RED, "ATTACKER", A.WHITE,
         "one machine . 200 threads", RGBColor(0xFF, 0xD9, 0xD3))
    # target
    tx = 4.0
    node(slide, tx, by, 2.5, bh, A.NAVY2, "TARGET SERVER", A.WHITE)
    A.text(slide, tx + 0.2, by + 0.5, 2.1, 0.25,
           [[("CPU . memory . sockets", A.BODY_FONT, 9, A.WHITE_DIM, False, False)]],
           align=PP_ALIGN.CENTER)
    A.rect(slide, tx + 0.3, by + 0.82, 1.9, 0.16, RGBColor(0x24, 0x3B, 0x66))   # track
    A.rect(slide, tx + 0.3, by + 0.82, 1.9, 0.16, A.RED)                        # full
    A.text(slide, tx + 0.2, by + 1.0, 2.1, 0.25,
           [[("100% exhausted", A.HEAD_FONT, 9, RGBColor(0xFF, 0xB0, 0xA6), True, False)]],
           align=PP_ALIGN.CENTER)
    # real users
    ux = 7.1
    node(slide, ux, by, 2.5, bh, A.PANEL, "REAL USERS", A.NAVY, border=A.RED)
    den = A.rect(slide, ux + 0.75, by + 0.66, 1.0, 0.34, A.RED, shape=MSO_SHAPE.ROUNDED_RECTANGLE)
    den.adjustments[0] = 0.5
    A.text(slide, ux + 0.75, by + 0.66, 1.0, 0.34,
           [[("DENIED", A.HEAD_FONT, 11, A.WHITE, True, False)]],
           align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)

    # flood arrows attacker -> target
    A.text(slide, 2.55, 1.18, 1.4, 0.28,
           [[("flood of requests", A.BODY_FONT, 9.5, A.RED, False, True)]],
           align=PP_ALIGN.CENTER)
    for yy in (1.62, 1.9, 2.18, 2.46, 2.74):
        A.arrow(slide, 2.62, yy, 0.85, 0.16, fill=A.RED)
    # consequence arrow target -> users
    A.arrow(slide, 6.55, by + bh / 2 - 0.18, 0.5, 0.36, fill=A.NAVY2)

    # captions under each node
    caps = [
        (0.4, "Sends overwhelming traffic over outbound connections, bypassing the firewall."),
        (4.0, "Resources are used up faster than they can free, so the server stalls."),
        (7.1, "Legitimate requests are dropped or time out. Service is denied."),
    ]
    for cx, txt in caps:
        A.text(slide, cx + 0.05, 3.02, 2.4, 0.6,
               [[(txt, A.BODY_FONT, 10, A.GRAY, False, False)]], align=PP_ALIGN.CENTER)

    # six flood vectors row
    A.text(slide, 0.4, 3.72, 1.85, 0.32,
           [[("SIX FLOOD", A.HEAD_FONT, 10, A.NAVY, True, False)],
            [("VECTORS", A.HEAD_FONT, 10, A.NAVY, True, False)]])
    vecs = ["HTTP", "TCP", "SMB", "ICMP", "UDP", "HOLD"]
    px, pw, pgap = 2.25, 0.95, 0.16
    for i, v in enumerate(vecs):
        x = px + i * (pw + pgap)
        chip = A.rect(slide, x, 3.74, pw, 0.34, A.BLUE, shape=MSO_SHAPE.ROUNDED_RECTANGLE)
        chip.adjustments[0] = 0.5
        A.text(slide, x, 3.74, pw, 0.34,
               [[(v, A.HEAD_FONT, 10, A.WHITE, True, False)]],
               align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)

    A.banner(slide, 4.5, "THE PRINCIPLE",
             "No exploit needed. Enough volume exhausts the target's CPU, memory, and connection table until real users are denied.")
    A.presenter(slide, "COLIN")


def main():
    prs = Presentation(INPUT)
    slide = A.find_slide(prs, "DoS Demonstration")
    if slide is None:
        for s in prs.slides:
            for sh in s.shapes:
                if sh.has_text_frame and "How a DoS Attack Works" in sh.text_frame.text:
                    slide = s
    if slide is None:
        raise SystemExit("target slide not found")
    build(slide)
    slide.notes_slide.notes_text_frame.text = NOTES
    prs.save(OUTPUT)
    print("saved:", OUTPUT)


if __name__ == "__main__":
    main()
