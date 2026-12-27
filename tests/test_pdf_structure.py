"""
PDF structure signals that used to come from PyMuPDF and now come from pikepdf
(structure) and pypdfium2 (rendering): revision count, linearization,
encryption, JavaScript, object streams, damaged files and embedded-image
extraction.

The expected values are the ones PyMuPDF produced for the same constructions
(differential check run when PyMuPDF was removed); these tests pin them so a
library upgrade cannot move a verdict silently.
"""
from __future__ import annotations

import io
import re

import pikepdf
import pytest
from PIL import Image

from tests import images as I
from tests.mcp_client import call_tool

BASE = "https://files.example.test"
WORD = "Microsoft Word for Microsoft 365"
CONSISTENT = {
    "producer": WORD, "creator": WORD, "author": "Supplier SA",
    "creationDate": "D:20250301101500+00'00'", "modDate": "D:20250301101500+00'00'",
}
PAY_URL = "https://pay.example.com/inv/0001"
CBU = "2850590940090418135201"


def _meta(web, pdf: bytes, mode: str = "full"):
    url = web.serve(f"{BASE}/doc.pdf", pdf, "application/pdf")
    return call_tool("analyze_pdf_metadata", file_url=url, report_mode=mode)


def _revisions(pdf: bytes, n: int) -> bytes:
    for _ in range(n):
        pdf = I.append_revision(pdf, CONSISTENT)
    return pdf


# ---------------------------------------------------------------------------
# Incremental updates (revision count)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("appended,flagged", [(0, False), (1, False), (2, False), (3, True), (4, True)])
def test_incremental_update_count(web, appended, flagged):
    # revisions = 1 + appended; more than 3 adds 10 points and a flag
    res = _meta(web, _revisions(I.make_pdf(info=CONSISTENT), appended))
    assert res.verdict == "METADATA_CONSISTENT", res.text
    if flagged:
        assert f"PDF has {1 + appended} incremental update(s)" in res.text, res.text
        assert "CONFIDENCE: 90/100" in res.text
    else:
        assert "incremental update(s)" not in res.text, res.text
        assert "CONFIDENCE: 100/100" in res.text


def test_signatures_count_as_revisions(web):
    from tests import pki

    signed = pki.sign_pdf(I.make_pdf(info=CONSISTENT))
    signed = pki.sign_pdf(signed, field_name="Signature2")
    assert "incremental update(s)" not in _meta(web, signed).text   # 3 revisions
    res = _meta(web, pki.sign_pdf(signed, field_name="Signature3"))
    assert "PDF has 4 incremental update(s)" in res.text, res.text


def test_linearized_file_is_one_revision(web):
    lin = I.save_with(I.make_pdf(info=CONSISTENT, pages=3), linearize=True)
    assert pikepdf.open(io.BytesIO(lin)).is_linearized
    # a linearized file has two xref sections; the first-page one is not a save
    assert "incremental update(s)" not in _meta(web, _revisions(lin, 2)).text
    res = _meta(web, _revisions(lin, 3))
    assert "PDF has 4 incremental update(s)" in res.text, res.text


def test_xref_stream_file_revisions(web):
    objstm = I.save_with(I.make_pdf(info=CONSISTENT),
                         object_stream_mode=pikepdf.ObjectStreamMode.generate)
    assert b"/ObjStm" in objstm and b"/XRef" in objstm
    res = _meta(web, objstm)
    assert res.verdict == "METADATA_CONSISTENT", res.text
    assert "CONFIDENCE: 100/100" in res.text
    assert f"Producer: {WORD} [Microsoft Word / Office]" in res.text


def test_damaged_xref_counts_as_one_revision(web):
    # A /Prev pointing nowhere: readers rebuild the xref by scanning, and the
    # revision history is lost (counted as 1, as PyMuPDF did).
    pdf = _revisions(I.make_pdf(info=CONSISTENT), 4)
    m = list(re.finditer(rb"/Prev (\d+)", pdf))[-1]
    broken = pdf[:m.start(1)] + str(int(m.group(1)) + 3).encode() + pdf[m.end(1):]
    res = _meta(web, broken)
    assert "incremental update(s)" not in res.text, res.text


# ---------------------------------------------------------------------------
# Encryption
# ---------------------------------------------------------------------------

def _encrypted(**enc) -> bytes:
    xmp = ('<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF '
           'xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
           '<rdf:Description xmlns:xmp="http://ns.adobe.com/xap/1.0/">'
           "<xmp:CreateDate>2025-03-01T10:15:00Z</xmp:CreateDate>"
           "</rdf:Description></rdf:RDF></x:xmpmeta>")
    return I.save_with(I.make_pdf(info=CONSISTENT, xmp=xmp), encryption=pikepdf.Encryption(**enc))


@pytest.mark.parametrize("enc", [
    dict(owner="owner", user=""),
    dict(owner="owner", user="", R=4),
    dict(owner="owner", user="", R=3, aes=False, metadata=False),
    dict(owner="owner", user="", allow=pikepdf.Permissions(
        extract=False, modify_other=False, print_lowres=False, print_highres=False)),
], ids=["aes256", "aes128", "rc4", "restricted"])
def test_owner_password_only_reads_like_plain(web, enc):
    # Opens with the empty user password: metadata and XMP are read, and it
    # is not "encrypted" for the verdict (permissions do not score).
    res = _meta(web, _encrypted(**enc))
    assert res.verdict == "METADATA_CONSISTENT", res.text
    assert "CONFIDENCE: 100/100" in res.text
    assert "Author: Supplier SA" in res.text
    assert "PDF is encrypted" not in res.text


def test_user_password_is_encrypted_and_unreadable(web):
    res = _meta(web, _encrypted(owner="owner", user="user"))
    assert res.verdict == "METADATA_INCONSISTENT", res.text
    assert "CONFIDENCE: 75/100" in res.text
    assert "PDF is encrypted" in res.text
    assert "No timestamps in metadata — may have been stripped" in res.text


def test_user_password_javascript_still_detected(web):
    # Names are not encrypted: /S /JavaScript is visible without the password.
    pdf = I.make_pdf(info=CONSISTENT, javascript=True)
    pdf = I.save_with(pdf, encryption=pikepdf.Encryption(owner="owner", user="user"))
    res = _meta(web, pdf)
    assert res.verdict == "METADATA_SUSPICIOUS", res.text
    assert "JavaScript detected" in res.text


def test_qr_on_user_password_pdf_is_an_error(web):
    pdf = I.save_with(I.pdf_with_image(I.to_bytes(I.qr_image(PAY_URL))),
                      encryption=pikepdf.Encryption(owner="owner", user="user"))
    url = web.serve(f"{BASE}/locked.pdf", pdf, "application/pdf")
    res = call_tool("inspect_qr_code", file_url=url)
    assert res.text == "[FakeSpotter Error] ValueError: document closed or encrypted"


def test_qr_on_owner_password_pdf_is_decoded(web):
    pdf = I.save_with(I.pdf_with_image(I.to_bytes(I.qr_image(PAY_URL))),
                      encryption=pikepdf.Encryption(owner="owner", user=""))
    url = web.serve(f"{BASE}/owner.pdf", pdf, "application/pdf")
    res = call_tool("inspect_qr_code", file_url=url, expected_data=PAY_URL, report_mode="full")
    assert res.verdict == "QR_MATCH", res.text


# ---------------------------------------------------------------------------
# JavaScript
# ---------------------------------------------------------------------------

def _with_catalog(pdf: bytes, edit, **save) -> bytes:
    with pikepdf.open(io.BytesIO(pdf)) as doc:
        edit(doc)
        out = io.BytesIO()
        doc.save(out, **save)
    return out.getvalue()


def _names_tree(doc):
    act = doc.make_indirect(pikepdf.Dictionary(S=pikepdf.Name.JavaScript,
                                               JS=doc.make_stream(b"app.alert('hi');")))
    doc.Root.Names = pikepdf.Dictionary(JavaScript=doc.make_indirect(
        pikepdf.Dictionary(Names=pikepdf.Array([pikepdf.String("init"), act]))))


def _page_aa_js_only(doc):
    doc.pages[0].obj.AA = pikepdf.Dictionary(
        O=doc.make_indirect(pikepdf.Dictionary(JS=pikepdf.String("x=1"))))


@pytest.mark.parametrize("edit,save", [
    (_names_tree, {}),
    (_page_aa_js_only, {}),
    (lambda d: None, {"object_stream_mode": pikepdf.ObjectStreamMode.generate}),
], ids=["names-tree", "js-key-only", "in-object-stream"])
def test_javascript_variants_detected(web, edit, save):
    base = I.make_pdf(info=CONSISTENT, javascript=(edit.__name__ == "<lambda>"))
    res = _meta(web, _with_catalog(base, edit, **save))
    assert "JavaScript detected" in res.text, res.text
    assert res.verdict == "METADATA_INCONSISTENT"


def test_javascript_only_in_stream_data_is_not_flagged(web):
    pdf = I.make_pdf("JavaScript /JS app.alert(1)", info=CONSISTENT)
    res = _meta(web, pdf)
    assert "JavaScript detected" not in res.text, res.text


# ---------------------------------------------------------------------------
# Info / XMP decoding
# ---------------------------------------------------------------------------

def test_unicode_info_strings(web):
    pdf = I.make_pdf(info={**CONSISTENT, "author": "Proveedor Ñandú SA"})
    pdf = _with_catalog(pdf, lambda d: d.docinfo.__setitem__(
        "/Author", pikepdf.String("Proveedor Ñandú № 7")))
    res = _meta(web, pdf)
    assert "Author: Proveedor Ñandú № 7" in res.text, res.text


def test_xmp_in_compressed_stream_is_read(web):
    xmp = ('<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF '
           'xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
           '<rdf:Description xmlns:xmp="http://ns.adobe.com/xap/1.0/">'
           "<xmp:CreateDate>2023-01-10T09:00:00Z</xmp:CreateDate>"
           "</rdf:Description></rdf:RDF></x:xmpmeta>")
    # qpdf always writes /Metadata uncompressed, so the Flate-encoded stream
    # and the catalog that points to it are appended as a raw revision.
    import zlib

    base = I.make_pdf(info=CONSISTENT)
    with pikepdf.open(io.BytesIO(base)) as doc:
        root_num = doc.Root.objgen[0]
        catalog = doc.Root.unparse(resolved=True)[:-2]
        size = int(doc.trailer.Size)
    sx = int(re.findall(rb"startxref\s+(\d+)", base)[-1])
    data = zlib.compress(xmp.encode())
    pdf = base
    off_md = len(pdf)
    pdf += (b"%d 0 obj\n<< /Type /Metadata /Subtype /XML /Filter /FlateDecode /Length %d >>\n"
            b"stream\n" % (size, len(data)) + data + b"\nendstream\nendobj\n")
    off_root = len(pdf)
    pdf += b"%d 0 obj\n%s /Metadata %d 0 R >>\nendobj\n" % (root_num, catalog, size)
    xref = len(pdf)
    pdf += (b"xref\n%d 1\n%010d 00000 n \n%d 1\n%010d 00000 n \n"
            % (root_num, off_root, size, off_md))
    info_ref = re.search(rb"/Info (\d+ \d+ R)", base).group(1)
    pdf += (b"trailer\n<< /Size %d /Root %d 0 R /Info %s /Prev %d >>\nstartxref\n%d\n%%%%EOF\n"
            % (size + 1, root_num, info_ref, sx, xref))
    assert b"xmp:CreateDate" not in pdf
    assert pikepdf.open(io.BytesIO(pdf)).Root.Metadata.Filter == "/FlateDecode"
    res = _meta(web, pdf)
    assert "XMP CreateDate (2023-01-10)" in res.text, res.text


# ---------------------------------------------------------------------------
# Rendering and embedded images
# ---------------------------------------------------------------------------

def test_damaged_object_offset_still_renders(web):
    # The page content's xref offset points into the wrong place; the file is
    # repaired before rasterizing (PDFium alone would draw a blank page).
    pdf = I.pdf_with_image(I.to_bytes(I.qr_image(PAY_URL)))
    with pikepdf.open(io.BytesIO(pdf)) as doc:
        num = doc.pages[0].obj.Contents.objgen[0]
    off = pdf.index(b"%d 0 obj" % num)
    entry = b"%010d 00000 n " % off
    assert pdf.count(entry) == 1
    broken = pdf.replace(entry, b"%010d 00000 n " % (off + 7))
    url = web.serve(f"{BASE}/damaged.pdf", broken, "application/pdf")
    res = call_tool("inspect_qr_code", file_url=url, expected_data=PAY_URL, report_mode="full")
    assert res.verdict == "QR_MATCH", res.text


def test_qr_on_second_page(web):
    pdf = I.make_pdf(pages=2)
    with pikepdf.open(io.BytesIO(I.pdf_with_image(I.to_bytes(I.qr_image(CBU))))) as src, \
            pikepdf.open(io.BytesIO(pdf)) as dst:
        dst.pages.append(src.pages[0])
        out = io.BytesIO()
        dst.save(out)
    url = web.serve(f"{BASE}/p3.pdf", out.getvalue(), "application/pdf")
    res = call_tool("inspect_qr_code", file_url=url, expected_data=CBU, report_mode="full")
    assert res.verdict == "QR_MATCH", res.text
    assert "QR type detected: CBU (at page 3)" in res.text


def _correlate(web, named: dict[str, tuple[bytes, str]]):
    urls = [web.serve(f"{BASE}/{n}", body, ct) for n, (body, ct) in named.items()]
    return call_tool("correlate_documents", document_urls=urls, report_mode="full")


def test_small_qr_image_counts_as_asset(web):
    # The > 1 KiB filter is applied to the image as a PNG written the way
    # PyMuPDF wrote it; a smaller encoder would drop this 232 px QR code.
    qr_pdf = I.pdf_with_image(I.to_bytes(I.qr_image(CBU)))
    res = _correlate(web, {"qr.pdf": (qr_pdf, "application/pdf"),
                           "t.png": (I.to_bytes(I.invoice_template()), "image/png")})
    assert "doc_01: 2 asset(s) extracted from qr.pdf" in res.text, res.text


def test_cmyk_jpeg_asset_is_hashed_from_its_pixels(web):
    # PyMuPDF re-encoded CMYK JPEGs so that they decoded all black: every
    # such image matched every blank asset. The stored JPEG is used now.
    template = I.invoice_template()
    cmyk = I.to_bytes(template.convert("CMYK"), "JPEG", quality=90)
    with pikepdf.open(io.BytesIO(I.make_pdf())) as doc:
        st = pikepdf.Stream(doc, cmyk)
        st.Type, st.Subtype = pikepdf.Name.XObject, pikepdf.Name.Image
        st.Width, st.Height = template.size
        st.ColorSpace, st.BitsPerComponent = pikepdf.Name.DeviceCMYK, 8
        st.Filter = pikepdf.Name.DCTDecode
        page = doc.pages[0].obj
        page.Resources.XObject = pikepdf.Dictionary(Im0=doc.make_indirect(st))
        page.Contents = doc.make_stream(page.Contents.read_bytes()
                                        + b"q 150 0 0 200 355 582 cm /Im0 Do Q\n")
        out = io.BytesIO()
        doc.save(out)
    black = I.to_bytes(Image.new("RGB", (400, 400), "black"))
    res = _correlate(web, {"cmyk.pdf": (out.getvalue(), "application/pdf"),
                           "black.png": (black, "image/png")})
    assert res.verdict == "NO_CORRELATION", res.text
    res = _correlate(web, {"cmyk.pdf": (out.getvalue(), "application/pdf"),
                           "t.png": (I.to_bytes(template), "image/png")})
    assert res.verdict == "ASSETS_SHARED", res.text


def test_unreadable_pdf_errors(web):
    url = web.serve(f"{BASE}/trunc.pdf", b"%PDF-1.7\n%%EOF\n", "application/pdf")
    assert (call_tool("analyze_pdf_metadata", file_url=url).text
            == "[FakeSpotter Error] FileDataError: Failed to open stream")
    assert (call_tool("inspect_qr_code", file_url=url).text
            == "[FakeSpotter Error] FileDataError: Failed to open stream")
