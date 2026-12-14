"""Build the bundled three-page desktop quick-start guide (no network access)."""

from pathlib import Path
import shutil
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont
from reportlab.pdfgen.canvas import Canvas
from reportlab.lib.colors import HexColor
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont as PDFfont
from reportlab.platypus import Paragraph
from pypdf import PdfReader

root = Path(__file__).resolve().parents[1]
tmp = root / "tmp" / "pdfs"
out = root / "output" / "pdf"
tmp.mkdir(parents=True, exist_ok=True)
out.mkdir(parents=True, exist_ok=True)
filename = out / "NetScope-Quick-Start.pdf"
fontfile = (
    root
    / "web/node_modules/@fontsource-variable/inter/files/inter-latin-wght-normal.woff2"
)
for n, weight in [("Body", 420), ("Bold", 680), ("Title", 755)]:
    f = instantiateVariableFont(TTFont(fontfile), {"wght": weight})
    f.flavor = None
    for entry in list(f["name"].names):
        if entry.nameID == 6:
            f["name"].setName(
                "NetScopeGuide-" + n, 6, entry.platformID, entry.platEncID, entry.langID
            )
    f.save(tmp / (n + ".ttf"))
    pdfmetrics.registerFont(PDFfont(n, str(tmp / (n + ".ttf"))))
pdfmetrics.registerFontFamily(
    "Body", normal="Body", bold="Bold", italic="Body", boldItalic="Bold"
)

W, H = 612, 792
M = 39
maxwidth = W - 2 * M
navy = "#0E1926"
ink = "#102337"
body = "#364B60"
sub = "#506376"
white = "#FFFFFF"
foam = "#E6F6F3"
teal = "#006B61"
mint = "#41E2C6"
rule = "#D5E0E9"
light = "#F2F6F9"
warn = "#8A440B"
cream = "#FFF3E5"
c = Canvas(str(filename), pagesize=(W, H), pageCompression=1, invariant=1)
c.setTitle("NetScope | Quick start")
c.setAuthor("NetScope")
c.setSubject("Setup, home network, traffic protection and parental controls")


def fill(color):
    c.setFillColor(HexColor(color))


def rect(x, y, w, h, color, r=0):
    fill(color)
    c.roundRect(x, H - y - h, w, h, r, stroke=0, fill=1)


def line(x, y, x2, color=rule):
    c.setStrokeColor(HexColor(color))
    c.setLineWidth(0.7)
    c.line(x, H - y, x2, H - y)


def text(x, y, s, size=11, font="Body", color=ink, right=False):
    fill(color)
    c.setFont(font, size)
    assert (
        x - pdfmetrics.stringWidth(s, font, size) >= 5
        if right
        else x + pdfmetrics.stringWidth(s, font, size) < W - 4
    ), s
    if right:
        c.drawRightString(x, H - y, s)
    else:
        c.drawString(x, H - y, s)


def para(x, top, width, content, size=10.8, lead=15.5, color=body, limit=None):
    style = ParagraphStyle(
        name="p",
        fontName="Body",
        fontSize=size,
        leading=lead,
        spaceBefore=0,
        spaceAfter=0,
        textColor=HexColor(color),
        splitLongWords=0,
    )
    p = Paragraph(content, style)
    w, h = p.wrap(width, H)
    if limit and h > limit + 0.2:
        raise ValueError((content, h, limit))
    p.drawOn(c, x, H - top - h)
    return top + h


def logo(x, top):
    c.saveState()
    c.translate(x, H - top)
    c.scale(0.5, -0.5)
    for color, full in [(mint, True), ("#19BFA7", False)]:
        p = c.beginPath()
        p.moveTo(20, 1)
        p.lineTo(38, 8)
        p.lineTo(38, 19)
        p.curveTo(38, 30, 30, 38, 20, 43)
        if full:
            p.curveTo(10, 38, 2, 30, 2, 19)
            p.lineTo(2, 8)
        p.close()
        fill(color)
        c.drawPath(p, stroke=0, fill=1)
    p = c.beginPath()
    p.moveTo(2, 21)
    for a, b in [(11, 21), (15, 12), (22, 29), (27, 17), (29, 21), (38, 21)]:
        p.lineTo(a, b)
    c.setLineWidth(3.7)
    c.setLineJoin(1)
    c.setStrokeColor(HexColor(navy))
    c.drawPath(p, stroke=1)
    c.restoreState()


def start(number, title, subtitle, section):
    c.bookmarkPage("p" + str(number))
    c.addOutlineEntry(title, "p" + str(number), 0, False)
    rect(0, 0, W, 125, navy)
    logo(M - 1, 21)
    text(M + 26, 38, "NetScope", 15.5, "Title", white)
    text(W - M, 36, f"QUICK START     /     {section}", 9, "Bold", mint, True)
    text(M, 78, title, 27, "Title", white)
    text(M, 102, subtitle, 11.2, "Body", "#C7D6E6")
    for i in range(3):
        rect(M + i * 27, 122, 23, 3, mint if i + 1 == number else "#385165")
    line(M, 751, W - M)
    text(M, 771, "NetScope 1.1.0   /   Windows 10 & 11 and Linux x64", 9, "Body", sub)
    text(W - M, 771, f"{number}   /   3", 9, "Bold", teal, True)


def step(x, y, n, title, bodytext, width, limit):
    fill(foam)
    c.circle(x + 11, H - y - 11, 11, stroke=0, fill=1)
    text(x + 7.5, y + 15, str(n), 11, "Bold", teal)
    text(x + 32, y + 15, title, 12.5, "Bold")
    return para(x + 32, y + 23, width - 32, bodytext, 10.6, 15, body, limit)


def note(top, title, content, warning=False, height=80):
    rect(M, top, maxwidth, height, cream if warning else foam, 10)
    color = warn if warning else teal
    text(M + 16, top + 21, title, 11.4, "Bold", color)
    para(M + 16, top + 29, maxwidth - 32, content, 10.3, 14.3, ink, height - 36)


def heading(top, s):
    text(M, top, s, 16, "Bold")


start(
    1,
    "Install and open NetScope",
    "Start with a local check. Setup leaves your network settings alone.",
    "INSTALLATION",
)
heading(161, "Choose one installer")
rect(M, 176, 257, 149, light, 9)
rect(308, 176, 265, 149, light, 9)
text(53, 201, "Windows 10 or 11", 13, "Bold")
text(53, 223, "NetScope-Setup-x64.msi", 10.7, "Bold", teal)
para(
    53,
    235,
    229,
    "Open the MSI from a trusted download. The unsigned installer runs 14 offline checks and adds a NetScope folder to Start. If Windows blocks installation, follow your security policy.",
    10.45,
    14.7,
    limit=79,
)
text(322, 201, "Linux x64", 13, "Bold")
para(
    322,
    211,
    236,
    "On Ubuntu or Debian, open the <b>.deb</b> in your software manager. For a per-user install, open a terminal in Downloads and run the command below without sudo.",
    10.45,
    14.7,
    limit=76,
)
text(322, 303, "sh NetScope-Setup-Linux-x64.run", 10.45, "Bold", teal)
heading(360, "Pick a launcher in Start or Applications")
launches = [
    (
        "System Check",
        "See which features your computer supports. Missing options such as a packet driver do not prevent basic monitoring.",
    ),
    (
        "Offline Replay",
        "Explore the supplied sample traffic and alerts. You can practice reviews without changing a firewall or router.",
    ),
    (
        "Monitor",
        "Watch traffic totals and TCP connections on this computer. Choose this mode if you depend on a remote connection.",
    ),
    (
        "Home Network",
        "Find the router and review devices. Start here if you don’t know your router model. Follow the steps on page 2.",
    ),
    (
        "Protection",
        "Check new downloads, refresh network lists and block eligible threats when permitted. Review the precautions on page 3.",
    ),
]
for i, (label, desc) in enumerate(launches):
    y = 375 + i * 53
    line(M, y, W - M)
    text(M + 1, y + 23, label, 11.3, "Bold", teal if i == 3 else ink)
    para(176, y + 10, 397, desc, 10.45, 14.5, limit=32)
line(M, 640, W - M)
note(
    659,
    "Keep the console open",
    "The dashboard runs in your browser on this computer. Keep the private link secret. Press <b>Ctrl+C</b> in the console to stop before changing modes. Closing the browser tab alone leaves the monitor running.",
    height=78,
)
c.showPage()
start(
    2,
    "Find your home router",
    "Open NetScope Home Network on a computer connected to your own Wi-Fi or Ethernet.",
    "HOME NETWORK",
)
step(
    M,
    151,
    1,
    "Choose Router setup",
    "If you see several connections, select your home network. NetScope uses the computer’s existing network records to find a local router.",
    252,
    80,
)
step(
    M,
    256,
    2,
    "Leave “I’m not sure” selected",
    "Choose <b>Show me how</b>. Look for the brand on the Wi-Fi box, or open your internet provider’s official app. A separate modem may have no device controls.",
    252,
    83,
)
step(
    M,
    368,
    3,
    "Match the right device",
    "Look for <b>Devices</b> or <b>Clients</b> in the router app. Compare the hardware address with the one in NetScope. A name on its own can be misleading.",
    252,
    78,
)
image = root / "docs/Router-setup.png"
c.drawImage(str(image), 308, H - 151 - 254.4, width=265, height=254.4, mask="auto")
para(
    309,
    414,
    262,
    "Example only. Your network and router address will look different.",
    9.45,
    13.25,
    sub,
    28,
)
heading(492, "Decide how to manage access")
rows = [
    (
        "Any router",
        "Device watch checks for unfamiliar devices every 30 seconds. Choose <b>Known device</b> to clear a review, or <b>Keep connected</b> to guard against a pause. The local list can miss devices.",
    ),
    (
        "Direct pairing",
        "A compatible UniFi gateway shows connected clients. OpenWrt shows address leases. On supported FRITZ!Box models, you can also confirm <b>Pause</b> or <b>Resume</b> for eligible devices.",
    ),
    (
        "Other models",
        "Use <b>Open router settings</b> or the provider’s app. If the page is unavailable or shows a certificate warning, use the official app. Never ignore a security warning.",
    ),
]
for i, (label, desc) in enumerate(rows):
    y = 506 + i * 52
    line(M, y, W - M)
    text(M + 1, y + 20, label, 10.9, "Bold")
    para(155, y + 5, 418, desc, 10.1, 13.85, limit=42)
note(
    670,
    "Before pausing a device",
    "Only pause a device you can safely take offline. Resume it before ending pairing. Router restrictions can persist after NetScope closes. You can also restore access in the router’s own app.",
    True,
    72,
)
c.showPage()
start(
    3,
    "Turn on protection",
    "Use the browser companion for site rules and Protection for automatic host blocking.",
    "PROTECTION",
)
heading(160, "Connect a browser")
step(
    M,
    176,
    1,
    "Set your parent PIN",
    "Open <b>Parental controls</b> in a private session and set a separate 6 to 12 digit PIN. It also protects router changes. The panel locks after five minutes.",
    maxwidth,
    34,
)
step(
    M,
    244,
    2,
    "Choose what to block",
    "<b>Threat site blocking</b> starts on when paired. Family restrictions start off. Choose website categories, custom sites and a weekly schedule. Preview the rules, then select <b>Save changes</b>.",
    maxwidth,
    47,
)
step(
    M,
    324,
    3,
    "Pair each browser profile",
    "Choose <b>Setup guide</b>, download the private companion and unzip it. If your Chrome or Edge profile permits local extensions, use <b>Extensions</b>, <b>Developer mode</b> and <b>Load unpacked</b>. Select the folder with manifest.json. Open NetScope Family and check sync.",
    maxwidth,
    61,
)
line(M, 415, W - M)
heading(444, "Check the host and teach the model")
para(
    M,
    456,
    maxwidth,
    "Use <b>NetScope Protection</b> only with local access. On Windows, run it as administrator for real blocking. Linux needs nftables and network administration privileges. Check <b>Settings</b> for the current status. Missing permissions can leave the system in monitoring mode.",
    10.65,
    15.2,
    limit=48,
)
para(
    M,
    517,
    maxwidth,
    "Open <b>Threats</b> to review an alert. <b>Confirm threat</b> adds it to the blacklist. <b>Mark safe</b> adds a whitelist exception. Use <b>Decision lists</b> to correct a mistake. The AI learns which alerts you prioritize. Its score shows past agreement with your reviews. It cannot guarantee detection.",
    10.65,
    15.2,
    limit=48,
)
para(
    M,
    579,
    maxwidth,
    "<b>Test safely.</b> Check the supplied test-fingerprint.txt in <b>Threat library</b>. For IDS alerts, use <b>Snort IDS</b> to import snort3.ndjson. A separate IDS sensor is needed for live Snort alerts.",
    10.65,
    15.2,
    limit=47,
)
note(
    649,
    "If a connection is blocked",
    "Check <b>Firewall</b> and <b>Decision lists</b>. Temporary TCP blocks last ten minutes. Remove manual rules before uninstalling. Browser rules can outlast NetScope. Turn them off, save and verify sync, or remove the companion. Keep your antivirus and browser up to date.",
    True,
    89,
)
c.showPage()
c.save()
pdf = PdfReader(filename)
assert len(pdf.pages) == 3
for p, term in zip(pdf.pages, ["System Check", "Router setup", "Threat site blocking"]):
    assert term in p.extract_text()
shutil.copyfile(filename, root / "docs" / filename.name)
print(filename)
