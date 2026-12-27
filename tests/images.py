"""
Deterministic image / PDF fixtures built at test time with real Pillow,
pikepdf and qrcode (nothing binary is committed).
"""
from __future__ import annotations

import io

from PIL import Image, ImageDraw, ImageEnhance


def to_bytes(img: Image.Image, fmt: str = "PNG", **kw) -> bytes:
    buf = io.BytesIO()
    img.save(buf, format=fmt, **kw)
    return buf.getvalue()


def invoice_template(total: str = "1,234.56") -> Image.Image:
    """A fake supplier invoice: logo block, header bar, table lines, total."""
    img = Image.new("RGB", (600, 800), "white")
    d = ImageDraw.Draw(img)
    d.rectangle((30, 30, 190, 130), fill=(20, 60, 160))           # logo
    d.ellipse((60, 45, 160, 115), fill=(250, 200, 30))
    d.rectangle((220, 40, 570, 70), fill=(40, 40, 40))             # header bar
    d.rectangle((30, 160, 570, 200), fill=(200, 215, 235))         # table head
    for y in range(220, 620, 40):
        d.line((30, y, 570, y), fill=(120, 120, 120), width=2)
    d.rectangle((360, 650, 570, 720), outline=(0, 0, 0), width=4)  # total box
    d.text((380, 675), f"TOTAL USD {total}", fill=(0, 0, 0))
    return img


def near_duplicate(img: Image.Image) -> Image.Image:
    """Same template, edited total, slightly brighter, re-compressed as JPEG."""
    edited = img.copy()
    d = ImageDraw.Draw(edited)
    d.rectangle((362, 652, 568, 718), fill="white")
    d.text((380, 675), "TOTAL USD 9,234.56", fill=(0, 0, 0))
    edited = ImageEnhance.Brightness(edited).enhance(1.05)
    return Image.open(io.BytesIO(to_bytes(edited, "JPEG", quality=70))).convert("RGB")


def unrelated_image() -> Image.Image:
    """A different document: vertical stripes and a diagonal band."""
    img = Image.new("RGB", (600, 800), (235, 235, 235))
    d = ImageDraw.Draw(img)
    for x in range(0, 600, 60):
        d.rectangle((x, 0, x + 25, 800), fill=(30, 120, 60))
    d.polygon([(0, 800), (600, 0), (600, 200), (150, 800)], fill=(180, 30, 30))
    return img


def blank_image() -> Image.Image:
    return Image.new("RGB", (400, 400), "white")


def qr_image(data: str) -> Image.Image:
    import qrcode

    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=8, border=4)
    qr.add_data(data)
    qr.make(fit=True)
    return qr.make_image(fill_color="black", back_color="white").get_image().convert("RGB")


# ---------------------------------------------------------------------------
# PDFs (pikepdf)
# ---------------------------------------------------------------------------

A4 = (595, 842)

# Info keys as the tests name them -> PDF Info dictionary keys
_INFO_KEYS = {
    "producer": "/Producer", "creator": "/Creator", "author": "/Author",
    "title": "/Title", "subject": "/Subject", "keywords": "/Keywords",
    "creationDate": "/CreationDate", "modDate": "/ModDate",
}


def _escape(text: str) -> bytes:
    return (text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            .encode("latin-1"))


def _image_xobject(pdf, png: bytes):
    """A Flate RGB image XObject from PNG/JPEG bytes (alpha dropped)."""
    import zlib

    import pikepdf

    img = Image.open(io.BytesIO(png)).convert("RGB")
    st = pikepdf.Stream(pdf, zlib.compress(img.tobytes()))
    st.Type = pikepdf.Name.XObject
    st.Subtype = pikepdf.Name.Image
    st.Width, st.Height = img.size
    st.ColorSpace = pikepdf.Name.DeviceRGB
    st.BitsPerComponent = 8
    st.Filter = pikepdf.Name.FlateDecode
    return pdf.make_indirect(st), img.size


def make_pdf(text: str = "INVOICE 0001", *, info: dict[str, str] | None = None,
             image: bytes | None = None, image_rect=(330, 60, 530, 260),
             xmp: str | None = None, javascript: bool = False, pages: int = 1) -> bytes:
    """A PDF with ``text`` at (72, 72) from the top-left on every A4 page.

    ``info`` fills the Info dictionary (keys as in ``_INFO_KEYS``), ``image``
    (PNG/JPEG bytes) is drawn on the first page inside ``image_rect`` (x0, y0,
    x1, y1 from the top-left, aspect ratio kept, centred), ``xmp`` becomes the
    catalog's /Metadata stream and ``javascript`` adds a JavaScript
    /OpenAction. Objects are written uncompressed (no object streams), so Info
    strings appear in the file as plain bytes.
    """
    import pikepdf
    from pikepdf import Array, Dictionary, Name, String

    pdf = pikepdf.new()
    font = pdf.make_indirect(Dictionary(Type=Name.Font, Subtype=Name.Type1,
                                        BaseFont=Name.Helvetica, Encoding=Name.WinAnsiEncoding))
    w, h = A4
    for n in range(pages):
        content = b"BT /F1 14 Tf 72 %d Td (" % (h - 72) + _escape(text) + b") Tj ET\n"
        resources = Dictionary(Font=Dictionary(F1=font))
        if image is not None and n == 0:
            xobj, (iw, ih) = _image_xobject(pdf, image)
            x0, y0, x1, y1 = image_rect
            scale = min((x1 - x0) / iw, (y1 - y0) / ih)
            dw, dh = iw * scale, ih * scale
            left = x0 + ((x1 - x0) - dw) / 2
            bottom = h - y1 + ((y1 - y0) - dh) / 2
            content += b"q %.4f 0 0 %.4f %.4f %.4f cm /Im0 Do Q\n" % (dw, dh, left, bottom)
            resources.XObject = Dictionary(Im0=xobj)
        page = Dictionary(Type=Name.Page, MediaBox=Array([0, 0, w, h]),
                          Contents=pdf.make_stream(content), Resources=resources)
        pdf.pages.append(pikepdf.Page(page))
    for key, value in (info or {}).items():
        pdf.docinfo[_INFO_KEYS[key]] = String(value)
    if xmp is not None:
        pdf.Root.Metadata = pdf.make_stream(xmp.encode("utf-8"), Type=Name.Metadata,
                                            Subtype=Name.XML)
    if javascript:
        pdf.Root.OpenAction = pdf.make_indirect(
            Dictionary(S=Name.JavaScript, JS=String("app.alert(1)")))
    out = io.BytesIO()
    # fix_metadata_version=False: keep the XMP exactly as given
    pdf.save(out, deterministic_id=True, fix_metadata_version=False)
    return out.getvalue()


def pdf_with_image(img_png: bytes | None, text: str = "INVOICE 0001") -> bytes:
    """One A4 page with ``text`` and, optionally, the PNG drawn at the top right."""
    return make_pdf(text, image=img_png)


def append_revision(pdf: bytes, info: dict[str, str] | None = None) -> bytes:
    """Append one incremental update (classic xref section with /Prev) that
    replaces the Info dictionary, the way an editor's "save" does. Works on
    any file whose last startxref points at a classic xref table."""
    import re

    sx = int(re.findall(rb"startxref\s+(\d+)", pdf)[-1])
    trailer = pdf[pdf.index(b"trailer", sx):]
    size = int(re.search(rb"/Size\s+(\d+)", trailer).group(1))
    root = re.search(rb"/Root\s+(\d+\s+\d+\s+R)", trailer).group(1)
    entries = info or {"modDate": "D:20250302101500+00'00'"}
    body = b" ".join(_INFO_KEYS[k].encode() + b" (" + _escape(v) + b")" for k, v in entries.items())
    out = pdf if pdf.endswith(b"\n") else pdf + b"\n"
    obj_offset = len(out)
    out += b"%d 0 obj\n<< %s >>\nendobj\n" % (size, body)
    xref_offset = len(out)
    out += b"xref\n%d 1\n%010d 00000 n \n" % (size, obj_offset)
    out += (b"trailer\n<< /Size %d /Root %s /Info %d 0 R /Prev %d >>\nstartxref\n%d\n%%%%EOF\n"
            % (size + 1, root, size, sx, xref_offset))
    return out


def save_with(pdf: bytes, **save_kwargs) -> bytes:
    """Re-save ``pdf`` with pikepdf, e.g. ``linearize=True``,
    ``encryption=pikepdf.Encryption(...)`` or object streams."""
    import pikepdf

    out = io.BytesIO()
    with pikepdf.open(io.BytesIO(pdf)) as doc:
        doc.save(out, **save_kwargs)
    return out.getvalue()
