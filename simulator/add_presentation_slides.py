"""
Rebuild the SentinelArc presentation slides in the deck's light infographic
style (matching slides 14/15/16), always from the pristine backup so re-runs
never duplicate slides.

Final order produced:
  17  THE CHALLENGE OF THE EXPERIMENTATION   (redesigned: limitations content)
  18  HOW THE SYSTEM WORKS                    (new: end-to-end data-flow diagram)
  19  LIVE DEMO                               (existing, unchanged)
  20  PROVEN ON REAL HARDWARE                 (new: 4 screenshots, light style)

Speaker notes (~2:20 total) are written to 17/18/19/20.
On-slide text is English; no em-dashes.

    py add_presentation_slides.py [input.pptx] [output.pptx]

Default input = screenshots/CybersecurityVersion3.backup.pptx (pristine),
output = screenshots/CybersecurityVersion3.pptx.
"""
import os
import sys
import shutil

from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from PIL import Image

HERE = os.path.dirname(os.path.abspath(__file__))
SHOTS = os.path.join(HERE, "screenshots")
MAIN = os.path.join(SHOTS, "CybersecurityVersion3.pptx")
BACKUP = os.path.join(SHOTS, "CybersecurityVersion3.backup.pptx")
INPUT = sys.argv[1] if len(sys.argv) > 1 else (BACKUP if os.path.exists(BACKUP) else MAIN)
OUTPUT = sys.argv[2] if len(sys.argv) > 2 else MAIN
PRESENTER = "CHANG HYUN"

# ---- palette sampled from the deck's infographic slides ---------------------
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
NAVY = RGBColor(0x0C, 0x23, 0x55)     # titles / headings
NAVY2 = RGBColor(0x00, 0x24, 0x78)    # deep accent
BLUE = RGBColor(0x1C, 0x5A, 0xB0)     # accent rule / badges
BLUE_D = RGBColor(0x00, 0x48, 0x90)   # banner / deep blue
RED = RGBColor(0xC0, 0x39, 0x2B)      # counter-attack highlight
PANEL = RGBColor(0xEE, 0xF3, 0xFB)    # light card panel
BORDER = RGBColor(0xD2, 0xDC, 0xEC)   # card border
CORNER = RGBColor(0xDC, 0xE8, 0xF7)   # corner accent
CORNER2 = RGBColor(0xEB, 0xF1, 0xFA)
GRAY = RGBColor(0x53, 0x63, 0x77)     # body text
GRAY_SUB = RGBColor(0x6B, 0x7A, 0x8C)
WHITE_DIM = RGBColor(0xDD, 0xE6, 0xF2)

TITLE_FONT = "Tomorrow SemiBold"
HEAD_FONT = "Tomorrow SemiBold"
BODY_FONT = "Calibri"

EMU_W, EMU_H = 9144000, 5143500


# ----------------------------------------------------------------------------
def _no_shadow(sh):
    sh.shadow.inherit = False


def clear_all(slide):
    for sh in list(slide.shapes):
        sh._element.getparent().remove(sh._element)


def strip_placeholders(slide):
    for ph in list(slide.placeholders):
        ph._element.getparent().remove(ph._element)


def rect(slide, l, t, w, h, fill, line=None, line_w=0.75, shape=MSO_SHAPE.RECTANGLE,
         rotation=0):
    s = slide.shapes.add_shape(shape, Inches(l), Inches(t), Inches(w), Inches(h))
    s.fill.solid()
    s.fill.fore_color.rgb = fill
    if line is None:
        s.line.fill.background()
    else:
        s.line.color.rgb = line
        s.line.width = Pt(line_w)
    if rotation:
        s.rotation = rotation
    _no_shadow(s)
    return s


def text(slide, l, t, w, h, runs, *, align=PP_ALIGN.LEFT, anchor=MSO_ANCHOR.TOP,
         wrap=True, space=None):
    """runs: list of paragraphs; each paragraph is list of (txt, font, size, color, bold, italic)."""
    tb = slide.shapes.add_textbox(Inches(l), Inches(t), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = wrap
    tf.vertical_anchor = anchor
    tf.margin_left = tf.margin_right = Inches(0.04)
    tf.margin_top = tf.margin_bottom = Inches(0.02)
    for i, para in enumerate(runs):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        if space is not None:
            p.space_after = Pt(space)
        for (txt, font, size, color, bold, italic) in para:
            r = p.add_run()
            r.text = txt
            r.font.name = font
            r.font.size = Pt(size)
            r.font.bold = bold
            r.font.italic = italic
            r.font.color.rgb = color
    return tb


def light_bg(slide):
    rect(slide, 0, 0, 10, 5.625, WHITE)
    # subtle diagonal corner accents
    rect(slide, 7.7, 0, 2.3, 1.25, CORNER, shape=MSO_SHAPE.RIGHT_TRIANGLE, rotation=180)
    rect(slide, 0, 4.42, 2.1, 1.2, CORNER2, shape=MSO_SHAPE.RIGHT_TRIANGLE)


def shield(slide, l, t, size):
    # emblem mark (hexagon) + inner check chevron, navy
    s = slide.shapes.add_shape(MSO_SHAPE.HEXAGON, Inches(l), Inches(t), Inches(size), Inches(size))
    s.fill.solid()
    s.fill.fore_color.rgb = NAVY2
    s.line.fill.background()
    _no_shadow(s)
    chk = slide.shapes.add_shape(MSO_SHAPE.CHEVRON, Inches(l + size * 0.28),
                                 Inches(t + size * 0.34), Inches(size * 0.4), Inches(size * 0.32))
    chk.rotation = 90
    chk.fill.solid()
    chk.fill.fore_color.rgb = WHITE
    chk.line.fill.background()
    _no_shadow(chk)
    return s


def header(slide, title, subtitle):
    shield(slide, 0.42, 0.3, 0.42)
    text(slide, 1.0, 0.26, 8.4, 0.6,
         [[(title, TITLE_FONT, 27, NAVY, True, False)]])
    text(slide, 1.02, 0.82, 8.4, 0.35,
         [[(subtitle, BODY_FONT, 12.5, GRAY_SUB, False, True)]])
    rect(slide, 1.04, 1.12, 1.7, 0.045, BLUE)


def presenter(slide, name=PRESENTER):
    text(slide, 7.4, 5.18, 2.4, 0.32,
         [[(name, BODY_FONT, 11, GRAY_SUB, True, False)]], align=PP_ALIGN.RIGHT)


def card(slide, l, t, w, h, fill=WHITE):
    c = rect(slide, l, t, w, h, fill, line=BORDER, line_w=1.0,
             shape=MSO_SHAPE.ROUNDED_RECTANGLE)
    c.adjustments[0] = 0.06
    return c


def badge(slide, l, t, d, label, fill=BLUE, color=WHITE, size=13):
    b = slide.shapes.add_shape(MSO_SHAPE.OVAL, Inches(l), Inches(t), Inches(d), Inches(d))
    b.fill.solid()
    b.fill.fore_color.rgb = fill
    b.line.fill.background()
    _no_shadow(b)
    tf = b.text_frame
    tf.word_wrap = False
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text = label
    r.font.name = HEAD_FONT
    r.font.size = Pt(size)
    r.font.bold = True
    r.font.color.rgb = color
    return b


def pill(slide, l, t, w, text_, fill=BLUE, color=WHITE):
    p = rect(slide, l, t, w, 0.26, fill, shape=MSO_SHAPE.ROUNDED_RECTANGLE)
    p.adjustments[0] = 0.5
    tf = p.text_frame
    tf.word_wrap = False
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    tf.margin_left = tf.margin_right = Inches(0.04)
    tf.margin_top = tf.margin_bottom = 0
    par = tf.paragraphs[0]
    par.alignment = PP_ALIGN.CENTER
    r = par.add_run()
    r.text = text_
    r.font.name = HEAD_FONT
    r.font.size = Pt(9)
    r.font.bold = True
    r.font.color.rgb = color
    return p


def banner(slide, t, label, body):
    b = rect(slide, 0.4, t, 9.2, 0.62, NAVY2, shape=MSO_SHAPE.ROUNDED_RECTANGLE)
    b.adjustments[0] = 0.25
    rect(slide, 0.4, t, 0.12, 0.62, BLUE, shape=MSO_SHAPE.ROUNDED_RECTANGLE)
    text(slide, 0.75, t, 8.7, 0.62,
         [[(label + "  ", BODY_FONT, 12, RGBColor(0x9F, 0xC4, 0xF0), True, False),
           (body, BODY_FONT, 12, WHITE, False, False)]],
         anchor=MSO_ANCHOR.MIDDLE)


def arrow(slide, l, t, w, h, fill=BLUE, shape=MSO_SHAPE.CHEVRON):
    a = slide.shapes.add_shape(shape, Inches(l), Inches(t), Inches(w), Inches(h))
    a.fill.solid()
    a.fill.fore_color.rgb = fill
    a.line.fill.background()
    _no_shadow(a)
    return a


def fit(path, cl, ct, cw, ch):
    iw, ih = Image.open(path).size
    s = min(cw / iw, ch / ih)
    w, h = iw * s, ih * s
    return cl + (cw - w) / 2, ct + (ch - h) / 2, w, h


def move_slide(prs, frm, to):
    lst = prs.slides._sldIdLst
    ids = list(lst)
    lst.remove(ids[frm])
    lst.insert(to, ids[frm])


# ============================================================================
# SLIDE 17 - The Challenge of the Experimentation (limitations)
# ============================================================================
def build_challenge(slide):
    clear_all(slide)
    light_bg(slide)
    header(slide, "The Challenge of the Experimentation",
           "Why a safe, lawful counter-attack is still an open problem")
    cards = [
        ("TECHNICAL LIMIT", BLUE, "Single-Host Defense",
         "Detection and response run after the network card. They protect the "
         "machine's CPU and connections, but cannot return saturated link "
         "bandwidth. We could only test on two isolated laptops, not at full scale."),
        ("LEGAL LIMIT", RED, "Hack-Back Is Restricted",
         "Retaliating against another computer is illegal in most jurisdictions, "
         "for example the U.S. Computer Fraud and Abuse Act, even when the target "
         "is the attacker."),
        ("THE OPEN PROBLEM", NAVY2, "Attribution Is Unsolved",
         "A lawful counter-attack needs certainty that the source IP is the true "
         "attacker. But attacks spoof their source and hide behind botnets of "
         "innocent machines, so attribution from traffic alone is near-impossible "
         "today."),
    ]
    w, h, gap = 2.9, 2.45, 0.3
    x0 = 0.4
    for i, (tag, tag_c, head, body) in enumerate(cards):
        x = x0 + i * (w + gap)
        card(slide, x, 1.4, w, h)
        pill(slide, x + 0.22, 1.62, 1.55, tag, fill=tag_c)
        text(slide, x + 0.22, 2.0, w - 0.44, 0.5,
             [[(head, HEAD_FONT, 15, NAVY, True, False)]])
        text(slide, x + 0.22, 2.5, w - 0.44, h - 1.2,
             [[(body, BODY_FONT, 11, GRAY, False, False)]], space=4)
    banner(slide, 4.12, "FUTURE WORK",
           "Reliable source attribution is the prerequisite for any safe, lawful counter-attack.")
    presenter(slide)


# ============================================================================
# SLIDE 18 - How the system works (end-to-end data flow)
# ============================================================================
def build_architecture(slide):
    light_bg(slide)
    strip_placeholders(slide)
    header(slide, "How the System Works: End-to-End Data Flow",
           "From a captured packet to detection, defense, and counter-measure")
    stages = [
        ("1", "CAPTURE", "Npcap tap reads every packet before the firewall", BLUE),
        ("2", "DETECT", "Per-second counters plus a 5s MDAFS flow score", BLUE),
        ("3", "ALERT", "Threshold check logs to dashboard and IncidentReporter", BLUE),
        ("4", "BLOCK", "Windows Firewall per-IP rule, synced to peer nodes", BLUE_D),
        ("5", "COUNTER", "Operator authorizes a C2 flood plus diversion", RED),
    ]
    w, h, step = 1.6, 1.42, 1.9
    x0, top = 0.4, 1.34
    for i, (num, head, body, col) in enumerate(stages):
        x = x0 + i * step
        c = card(slide, x, top, w, h, fill=WHITE if col != RED else RGBColor(0xFB, 0xEC, 0xEA))
        if col == RED:
            c.line.color.rgb = RED
        rect(slide, x, top, w, 0.12, col, shape=MSO_SHAPE.ROUNDED_RECTANGLE)
        badge(slide, x + w / 2 - 0.17, top + 0.2, 0.34, num, fill=col, size=12)
        text(slide, x + 0.06, top + 0.58, w - 0.12, 0.3,
             [[(head, HEAD_FONT, 12, NAVY if col != RED else RED, True, False)]],
             align=PP_ALIGN.CENTER)
        text(slide, x + 0.08, top + 0.86, w - 0.16, h - 0.9,
             [[(body, BODY_FONT, 8.5, GRAY, False, False)]], align=PP_ALIGN.CENTER, space=0)
        if i < len(stages) - 1:
            arrow(slide, x + w - 0.02, top + h / 2 - 0.16, 0.34, 0.32)
    # two supporting cards
    sy, sh_ = 3.05, 1.12
    card(slide, 0.4, sy, 4.5, sh_, fill=PANEL)
    text(slide, 0.62, sy + 0.12, 4.1, 0.3,
         [[("ScrubGate :8080  (always-on)", HEAD_FONT, 12, NAVY, True, False)]])
    text(slide, 0.62, sy + 0.42, 4.1, sh_ - 0.5,
         [[("A reverse proxy forwards only clean traffic to the backend (:5001). "
            "Ingress stays fully visible to detection while the backend stays protected.",
            BODY_FONT, 10.5, GRAY, False, False)]], space=0)
    card(slide, 5.1, sy, 4.5, sh_, fill=PANEL)
    text(slide, 5.32, sy + 0.12, 4.1, 0.3,
         [[("Why detection stays complete", HEAD_FONT, 12, NAVY, True, False)]])
    text(slide, 5.32, sy + 0.42, 4.1, sh_ - 0.5,
         [[("The capture tap sits before the Windows Firewall, so even after an IP "
            "is blocked, our sensors still see the full attack and keep scoring it.",
            BODY_FONT, 10.5, GRAY, False, False)]], space=0)
    banner(slide, 4.4, "REPORTING",
           "Confirmed incidents are recorded to IncidentReporter and shared with Prof. Cronin's incident-reporting research.")
    presenter(slide)


# ============================================================================
# SLIDE 20 - Proven on real hardware (4 screenshots)
# ============================================================================
def build_screens(slide):
    light_bg(slide)
    strip_placeholders(slide)
    header(slide, "Proven on Real Hardware",
           "Two laptops on a direct link: detection, blocking, and counter-attack, live")
    shots = [
        ("Launcher.png", "All services live: Detection, C2, Reporter, ScrubGate"),
        ("Auto block.jpg", "Real Windows Firewall rules block each attacker IP"),
        ("counter-attack.jpg", "Live counter-attack authorization on a detected flood"),
        ("Attack_edit.png", "Attacker Task Manager: 968 Mbps out, 7.1 Mbps back"),
    ]
    cols = [0.4, 5.1]
    rows = [1.18, 2.84]
    cw, ch = 4.5, 1.56
    for i, (fn, cap) in enumerate(shots):
        cl = cols[i % 2]
        rt = rows[i // 2]
        card(slide, cl, rt, cw, ch)
        l, t, w, h = fit(os.path.join(SHOTS, fn), cl + 0.12, rt + 0.1, cw - 0.24, ch - 0.48)
        slide.shapes.add_picture(os.path.join(SHOTS, fn), Inches(l), Inches(t), Inches(w), Inches(h))
        text(slide, cl + 0.12, rt + ch - 0.32, cw - 0.24, 0.3,
             [[(cap, BODY_FONT, 10.5, NAVY, True, False)]], align=PP_ALIGN.CENTER)
    banner(slide, 4.5, "AT SCALE",
           "One defender PC pushed the attacker to 7.1 Mbps inbound. With every client firing together, that figure multiplies.")
    presenter(slide)


def info_card(slide, x, y, w, h, tag, tag_c, head, body, head_sz=15, body_sz=11):
    card(slide, x, y, w, h)
    pw = min(w - 0.44, 0.3 + 0.082 * len(tag))
    pill(slide, x + 0.22, y + 0.18, pw, tag, fill=tag_c)
    text(slide, x + 0.22, y + 0.5, w - 0.44, 0.4,
         [[(head, HEAD_FONT, head_sz, NAVY, True, False)]])
    text(slide, x + 0.22, y + 0.92, w - 0.44, h - 1.0,
         [[(body, BODY_FONT, body_sz, GRAY, False, False)]], space=3)


# ============================================================================
# SLIDE 21 - Take-aways of the research
# ============================================================================
def build_takeaways(slide):
    clear_all(slide)
    light_bg(slide)
    header(slide, "Take-Aways of the Research",
           "What our system and experiment demonstrated")
    cards = [
        ("DETECTION + DEFENSE", BLUE, "One Integrated System",
         "On ordinary hardware, a single host detects, blocks, scrubs, and records "
         "a live DDoS in real time, with no operator action in the loop."),
        ("VERIFIED", BLUE_D, "Proven, Then Simulated",
         "We confirmed detection, blocking, and counter-attack on real laptops, then "
         "built a button-only simulator so anyone can see the full flow safely."),
        ("THE REAL BLOCKER", RED, "Attribution, Not Code",
         "Defending forward is limited less by code than by law and attribution: you "
         "cannot lawfully strike back until you can trust who the source really is."),
    ]
    w, h, gap = 2.9, 2.45, 0.3
    for i, (tag, tc, head, body) in enumerate(cards):
        info_card(slide, 0.4 + i * (w + gap), 1.4, w, h, tag, tc, head, body)
    banner(slide, 4.12, "TAKE-AWAY",
           "A working defense is achievable today; safe offense waits on attribution.")
    presenter(slide, "ARIBA")


# ============================================================================
# SLIDE 22 - Future work (simulator + AI)
# ============================================================================
def build_future(slide):
    clear_all(slide)
    light_bg(slide)
    header(slide, "Future Work",
           "Evolving the simulator and bringing in AI")
    cards = [
        ("SIMULATION", BLUE, "Scale the Simulator",
         "Grow it from one defender into a modeled fleet to estimate company-scale "
         "counter-attack capacity, well beyond a single PC's 7.1 Mbps."),
        ("AI . DETECTION", BLUE, "Smarter Detection",
         "Replace fixed thresholds with machine-learning anomaly detection and "
         "adaptive scoring to catch new patterns and cut false alarms."),
        ("AI . ATTRIBUTION", NAVY2, "Toward Attribution",
         "Train models on traffic behavior to separate spoofed and botnet sources "
         "from the true origin, the key to any lawful counter-attack."),
        ("AI . RESPONSE", RED, "Guided Response",
         "Use the simulator to safely train an AI policy that recommends block, "
         "scrub, or counter, keeping a human in the authorization loop."),
    ]
    cols = [0.4, 5.1]
    rows = [1.28, 2.98]
    w, h = 4.5, 1.5
    for i, (tag, tc, head, body) in enumerate(cards):
        info_card(slide, cols[i % 2], rows[i // 2], w, h, tag, tc, head, body,
                  head_sz=14, body_sz=10.5)
    banner(slide, 4.5, "FUTURE",
           "The simulator becomes a safe training ground for AI-driven detection, attribution, and response.")
    presenter(slide, "ARIBA")


# ----------------------------------------------------------------------------
NOTES_CHALLENGE = (
    "First, the honest challenge. Technically, our defense runs on a single host, "
    "after the network card: it protects the machine, but it cannot give back "
    "saturated link bandwidth, and we could only test on two laptops, not at full "
    "scale. Legally, hacking back is restricted almost everywhere, even against an "
    "attacker. It would require certainty that the source IP is the real attacker, "
    "but attacks spoof their source and hide behind botnets of innocent machines, "
    "so reliable attribution is not possible with today's technology. Solving that "
    "attribution problem is the future challenge."
)
NOTES_ARCH = (
    "So how does the system work, end to end. The capture tap reads every packet "
    "before the firewall, so detection stays complete. We score it with per-second "
    "counters and a five-second flow score, log confirmed alerts to the dashboard "
    "and IncidentReporter, and block the attacker at the Windows Firewall, syncing "
    "the block to peer nodes. ScrubGate forwards only clean traffic to the backend. "
    "And when the operator authorizes it, the system launches a counter-attack over "
    "C2 plus diversion. Every confirmed incident is shared with Prof. Cronin's "
    "incident-reporting research. The live demo runs this whole pipeline."
)
NOTES_DEMO = (
    "This is the full system, simulated end to end. I'll run it once. [press Auto "
    "Demo] On the left, the attacker launches a six-vector flood. In the center, the "
    "client detects it instantly and, with no operator action, blocks the source at "
    "the firewall, scrubs the flood, and traps the attacker in a honeypot. On the "
    "right, the server records the incident and asks us to authorize a response; we "
    "authorize, and the node floods the attacker back. Watch the attacker's Task "
    "Manager saturate and hang. And notice: even after the block, our link usage "
    "stays high, because we sit downstream of the link. Same dashboard and sequence "
    "as the real system."
)
NOTES_PROOF = (
    "And we ran it for real, on two laptops over a direct cable. The launcher shows "
    "every service live. This command proves the firewall rules are genuine, one per "
    "attacker IP. Here is the real authorization moment on a detected flood. And on "
    "the attacker's own machine: 968 megabits out, and 7.1 coming back from our "
    "counter-attack, from a single PC. At company scale, every client tied to one "
    "server fires together, so that number climbs far higher."
)


NOTES_TAKEAWAYS = (
    "To sum up. First, the engineering works: on ordinary hardware, a single system "
    "detects, blocks, scrubs, and records a live denial-of-service attack in real "
    "time, with no operator in the loop. We proved that on real laptops, and we "
    "packaged it into a button-only simulator so anyone can see the whole flow "
    "safely. But the real take-away is this: defending forward is limited less by "
    "code than by law and by attribution. You cannot lawfully strike back until you "
    "can trust who the source really is. A working defense is achievable today; safe "
    "offense waits on attribution."
)
NOTES_FUTURE = (
    "Which points to our future work, centered on the simulator and on AI. First, we "
    "can grow the simulator from a single defender into a modeled fleet, to estimate "
    "counter-attack capacity at company scale, well beyond one PC. Second, AI for "
    "detection: replace fixed thresholds with machine-learning anomaly detection that "
    "adapts to new patterns and cuts false alarms. Third, and most important, AI for "
    "attribution: train models on traffic behavior to separate spoofed and botnet "
    "sources from the true origin. And fourth, a guided response policy, trained "
    "safely in the simulator, that recommends block, scrub, or counter while keeping "
    "a human in the loop. The simulator becomes a safe training ground for AI-driven "
    "defense."
)


def find_slide(prs, title_text):
    for s in prs.slides:
        for sh in s.shapes:
            if sh.has_text_frame and title_text in sh.text_frame.text:
                return s
    return None


def main():
    prs = Presentation(INPUT)
    challenge = find_slide(prs, "THE CHALLENGE OF THE EXPERIMENTATION")
    live = find_slide(prs, "LIVE DEMO")
    takeaways = find_slide(prs, "TAKE AWAYS OF THE RESEARCH")
    future = find_slide(prs, "FUTURE WORK")
    layout = live.slide_layout

    build_challenge(challenge)
    build_takeaways(takeaways)
    build_future(future)

    arch = prs.slides.add_slide(layout)
    build_architecture(arch)
    move_slide(prs, len(prs.slides) - 1, 17)

    shots = prs.slides.add_slide(layout)
    build_screens(shots)
    move_slide(prs, len(prs.slides) - 1, 19)

    challenge.notes_slide.notes_text_frame.text = NOTES_CHALLENGE
    arch.notes_slide.notes_text_frame.text = NOTES_ARCH
    live.notes_slide.notes_text_frame.text = NOTES_DEMO
    shots.notes_slide.notes_text_frame.text = NOTES_PROOF
    takeaways.notes_slide.notes_text_frame.text = NOTES_TAKEAWAYS
    future.notes_slide.notes_text_frame.text = NOTES_FUTURE

    prs.save(OUTPUT)
    print("saved:", OUTPUT, "| slides:", len(prs.slides))


if __name__ == "__main__":
    main()
