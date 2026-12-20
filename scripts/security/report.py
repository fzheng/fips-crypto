"""Single-page human summary of the machine-readable evidence."""
from io import BytesIO

from reportlab.pdfgen.canvas import Canvas
from reportlab.lib.colors import HexColor


def render(docs):
    build = docs["build-provenance.json"]
    tests = docs["test-results.json"]
    full, standard = (build["artifacts"][p] for p in ("full", "standards"))
    stream = BytesIO()
    page = Canvas(stream, pagesize=(612, 792), invariant=True)
    page.setTitle("fips-crypto " + build["version"] + " | Security evidence")
    navy, muted, teal, pale = "#102b40", "#435d6b", "#006759", "#edf5f5"

    def fill(color):
        page.setFillColor(HexColor(color))

    def rect(x, y, w, h, color):
        fill(color)
        page.rect(x, y, w, h, stroke=0, fill=1)

    def label(x, y, value, size=10, color=navy, font="Helvetica"):
        fill(color)
        page.setFont(font, size)
        page.drawString(x, y, str(value))

    def heading(y, text):
        label(38, y, text, 14, navy, "Helvetica-Bold")

    rect(0, 675, 612, 117, navy)
    rect(0, 675, 8, 117, "#4bc9b6")
    label(38, 757, "FIPS-CRYPTO    /    " + build["version"], 11, "#70dac8", "Helvetica-Bold")
    label(38, 717, "Security evidence", 27, "#ffffff", "Helvetica-Bold")
    label(38, 693, build["generatedAt"] + "    |    " + build["profile"].upper() + " BUILD", 10, "#dbedef")
    heading(645, "Source and release artifacts")
    label(38, 625, "github.com/fzheng/fips-crypto     /     " + ("Modified checkout" if build["dirty"] else "Clean checkout"))
    label(38, 609, build["commit"], 10, muted, "Courier")
    for i, item in enumerate((full, standard)):
        y = 580 - 47 * i
        label(38, y, item["name"], 11, teal, "Helvetica-Bold")
        label(38, y - 16, "SHA-256  " + item["sha256"], 10, navy, "Courier")

    heading(476, "Recorded checks")
    browser = sum(r["passed"] for p in ("full", "standards") for r in tests[p]["browser"])
    statuses = {"not_run": "Not run", "passed": "Passed", "matched": "Matched"}
    rows = [
        ("Unit tests", f"{tests['vitest']:,} Vitest   /   {tests['full']['rust']} full and {tests['standards']['rust']} standards Rust"),
        ("OpenSSL interoperability", "18 parameter sets in each installed archive"),
        ("Browser and worker tests", f"{browser:,} checks across both profiles and three engines"),
        ("Clean archive rebuild", statuses[build["rebuild"]]),
        ("npm, RustSec and OSV", statuses[docs["vulnerability-report.json"]["status"]]),
        ("ClamAV", statuses[docs["malware-scan-report.json"]["status"]]),
    ]
    for i, (key, value) in enumerate(rows):
        y = 441 - i * 27
        if i % 2 == 0:
            rect(38, y - 8, 536, 27, pale)
        label(47, y, key, 10, navy, "Helvetica-Bold")
        label(234, y, value, 10, "#9c4c0c" if value == "Not run" else teal)

    heading(266, "Deployment boundary")
    for i, text in enumerate((
        "Both builds target FIPS 203, 204 and 205. The full package also includes experimental Bitcoin",
        "code and legacy seed recovery. Neither distribution has FIPS 140 validation or an independent",
        "security audit. Select an approved cryptographic module wherever policy requires validation.",
        "A passing scan cannot rule out malware, undisclosed vulnerabilities or side-channel leakage.",
    )):
        label(38, 243 - i * 15, text, 10.5, muted)
    rect(38, 85, 536, 76, pale)
    label(50, 140, "Before approval", 11, teal, "Helvetica-Bold")
    label(50, 121, "Verify GitHub attestations and archive digests. Review the JSON reports and both inventories.")
    label(50, 105, "Check provider configuration, key custody and the threat model in your deployment.")
    label(38, 48, "Government Security Assurance Center    /    docs/GOVERNMENT.md", 9, muted)
    label(540, 48, "1  /  1", 9, muted)
    page.showPage()
    page.save()
    return stream.getvalue()
