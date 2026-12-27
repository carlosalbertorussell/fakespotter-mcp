"""
FakeSpotter — utils/pdf_io.py
PDF reading and rendering shared by analyze_pdf_metadata, inspect_qr_code and
correlate_documents.

Backends (both permissively licensed):
  pikepdf   (MPL-2.0, qpdf)          — PDF structure: Info, XMP, objects,
                                       encryption, embedded images
  pypdfium2 (Apache-2.0 / BSD-3, PDFium) — page rasterization

These replaced PyMuPDF (AGPL-3.0). Where a value feeds a forensic verdict,
the helpers below reproduce what PyMuPDF/MuPDF reported for the same file,
so verdicts and scores did not move with the change of library:

  * incremental updates: MuPDF's pdf_count_versions(), i.e. the number of xref
    sections reached through startxref and the /Prev chain, minus one when the
    first object in the file is a linearization dictionary; 1 when the xref
    has to be rebuilt (damaged file).
  * xref length: MuPDF's pdf_xref_len(), the largest xref subsection end
    (first object number + count) over all sections.
  * encryption: "encrypted" means a user password is needed to open the file
    (owner-password-only PDFs open with the empty password, as in MuPDF).
  * permissions: the raw /P value (-4 when not encrypted, 0 when a password is
    needed).
"""
from __future__ import annotations

import io
import re
from dataclasses import dataclass


class FileDataError(RuntimeError):
    """The bytes could not be opened as a PDF at all."""


OPEN_FAILED = "Failed to open stream"
ENCRYPTED = "document closed or encrypted"


# ---------------------------------------------------------------------------
# Low-level tokenizing of xref sections and trailers (no decryption needed:
# xref tables, trailers and xref-stream dictionaries are never encrypted)
# ---------------------------------------------------------------------------

_OBJ_HEADER_RE = re.compile(rb"(\d+)[ \t\r\n\f\x00]+(\d+)[ \t\r\n\f\x00]+obj\b")
_INT_RE = re.compile(rb"[+-]?\d+")
_SUBSECTION_RE = re.compile(rb"(\d+)[ \t]+(\d+)")
_ENTRY_RE = re.compile(rb"[ \t\r\n\f\x00]*\d+[ \t]+\d+[ \t]+[fn]")


def _skip_ws(data: bytes, pos: int) -> int:
    n = len(data)
    while pos < n:
        c = data[pos:pos + 1]
        if c in (b" ", b"\t", b"\r", b"\n", b"\f", b"\x00"):
            pos += 1
        elif c == b"%":
            while pos < n and data[pos:pos + 1] not in (b"\r", b"\n"):
                pos += 1
        else:
            break
    return pos


def _dict_end(data: bytes, pos: int) -> int:
    """Given ``data[pos:pos+2] == b'<<'``, return the index just past the
    matching ``>>`` (strings, hex strings and comments are skipped)."""
    n = len(data)
    depth = 0
    while pos < n:
        two = data[pos:pos + 2]
        c = data[pos:pos + 1]
        if two == b"<<":
            depth += 1
            pos += 2
        elif two == b">>":
            depth -= 1
            pos += 2
            if depth == 0:
                return pos
        elif c == b"<":
            end = data.find(b">", pos + 1)
            if end < 0:
                raise ValueError("unterminated hex string")
            pos = end + 1
        elif c == b"(":
            level = 0
            while pos < n:
                ch = data[pos:pos + 1]
                if ch == b"\\":
                    pos += 2
                    continue
                if ch == b"(":
                    level += 1
                elif ch == b")":
                    level -= 1
                    if level == 0:
                        pos += 1
                        break
                pos += 1
        elif c == b"%":
            while pos < n and data[pos:pos + 1] not in (b"\r", b"\n"):
                pos += 1
        else:
            pos += 1
    raise ValueError("unterminated dictionary")


def _top_level(dict_bytes: bytes) -> bytes:
    """The dictionary's own entries, with nested dictionaries blanked out."""
    inner = dict_bytes[2:-2]
    out = bytearray()
    pos = 0
    while pos < len(inner):
        if inner[pos:pos + 2] == b"<<":
            end = _dict_end(inner, pos)
            out += b" " * (end - pos)
            pos = end
        else:
            out += inner[pos:pos + 1]
            pos += 1
    return bytes(out)


def _key_int(top: bytes, key: bytes) -> int | None:
    m = re.search(rb"/" + key + rb"(?![A-Za-z0-9#_.\-])[ \t\r\n\f\x00]*([+-]?\d+)", top)
    return int(m.group(1)) if m else None


def _key_present(top: bytes, key: bytes) -> bool:
    return re.search(rb"/" + key + rb"(?![A-Za-z0-9#_.\-])", top) is not None


@dataclass
class XrefSection:
    offset: int
    kind: str                 # "table" | "stream"
    dict_span: tuple[int, int]  # trailer / xref-stream dictionary, in file bytes
    size: int | None
    max_end: int              # largest subsection end (first + count)
    prev: int | None
    xrefstm: int | None


def _read_section(data: bytes, ofs: int) -> XrefSection:
    if ofs < 0 or ofs >= len(data):
        raise ValueError("xref offset out of range")
    pos = _skip_ws(data, ofs)
    if data.startswith(b"xref", pos):
        pos += 4
        max_end = 0
        while True:
            pos = _skip_ws(data, pos)
            if data.startswith(b"trailer", pos):
                pos += 7
                break
            m = _SUBSECTION_RE.match(data, pos)
            if not m:
                raise ValueError("bad xref subsection header")
            first, count = int(m.group(1)), int(m.group(2))
            pos = m.end()
            for _ in range(count):
                e = _ENTRY_RE.match(data, pos)
                if not e:
                    raise ValueError("bad xref entry")
                pos = e.end()
            max_end = max(max_end, first + count)
        pos = _skip_ws(data, pos)
        if not data.startswith(b"<<", pos):
            raise ValueError("no trailer dictionary")
        end = _dict_end(data, pos)
        top = _top_level(data[pos:end])
        return XrefSection(ofs, "table", (pos, end), _key_int(top, b"Size"), max_end,
                           _key_int(top, b"Prev"), _key_int(top, b"XRefStm"))
    m = _OBJ_HEADER_RE.match(data, pos)
    if not m:
        raise ValueError("no xref at offset")
    pos = _skip_ws(data, m.end())
    if not data.startswith(b"<<", pos):
        raise ValueError("xref stream without dictionary")
    end = _dict_end(data, pos)
    top = _top_level(data[pos:end])
    size = _key_int(top, b"Size")
    if size is None:
        raise ValueError("xref stream without /Size")
    max_end = size
    idx = re.search(rb"/Index(?![A-Za-z0-9#_.\-])[ \t\r\n\f\x00]*\[([^\]]*)\]", top)
    if idx:
        nums = [int(x) for x in _INT_RE.findall(idx.group(1))]
        for first, count in zip(nums[0::2], nums[1::2]):
            max_end = max(max_end, first + count)
    return XrefSection(ofs, "stream", (pos, end), size, max_end, _key_int(top, b"Prev"), None)


@dataclass
class XrefChain:
    sections: list[XrefSection]
    xref_len: int


def read_xref_chain(data: bytes) -> XrefChain | None:
    """Follow startxref and the /Prev chain. ``None`` when the chain is broken
    (a reader then has to rebuild the xref by scanning the file)."""
    sx = data.rfind(b"startxref")
    if sx < 0:
        return None
    m = _INT_RE.match(data, _skip_ws(data, sx + 9))
    if not m:
        return None
    ofs: int | None = int(m.group(0))
    sections: list[XrefSection] = []
    seen: set[int] = set()
    xref_len = 0
    try:
        while ofs is not None:
            if ofs in seen or len(sections) > 10_000:
                return None
            seen.add(ofs)
            sec = _read_section(data, ofs)
            sections.append(sec)
            xref_len = max(xref_len, sec.max_end)
            if sec.xrefstm is not None:
                stm = _read_section(data, sec.xrefstm)
                xref_len = max(xref_len, stm.max_end)
            ofs = sec.prev
    except (ValueError, IndexError):
        return None
    return XrefChain(sections, xref_len)


def _first_object_is_linearization_dict(data: bytes) -> bool:
    """True when the first object in the file is a linearization dictionary
    (``/Linearized`` with a non-zero number), as MuPDF checks it."""
    nl = re.search(rb"[\r\n]", data)
    pos = _skip_ws(data, nl.end() if nl else 0)
    m = _OBJ_HEADER_RE.match(data, pos)
    if not m:
        return False
    pos = _skip_ws(data, m.end())
    if not data.startswith(b"<<", pos):
        return False
    try:
        end = _dict_end(data, pos)
    except ValueError:
        return False
    v = re.search(rb"/Linearized(?![A-Za-z0-9#_.\-])[ \t\r\n\f\x00]*([+-]?(?:\d+\.?\d*|\.\d+))",
                  _top_level(data[pos:end]))
    return bool(v) and float(v.group(1)) != 0


def version_count(data: bytes, chain: XrefChain | None) -> int:
    """Number of saved revisions, as MuPDF's pdf_count_versions() reports it."""
    if chain is None:
        return 1
    return len(chain.sections) - int(_first_object_is_linearization_dict(data))


# ---------------------------------------------------------------------------
# Opening
# ---------------------------------------------------------------------------

@dataclass
class OpenedPdf:
    pdf: object               # pikepdf.Pdf; None if even the structure is unreadable
    needs_pass: bool          # a user password is required (not opened decrypted)
    chain: XrefChain | None   # None: xref damaged and rebuilt by scanning

    def close(self) -> None:
        if self.pdf is not None:
            self.pdf.close()


_REBUILT = "reconstruct cross-reference table"


def _touch(pdf) -> None:
    """Load what a reader resolves on opening (trailer, catalog, page tree
    root, Info) so that qpdf reports a damaged xref now."""
    for get in (lambda: pdf.Root, lambda: pdf.Root.Pages.Count, lambda: pdf.trailer.get("/Info")):
        try:
            get()
        except Exception:
            pass


def _without_encrypt(data: bytes, chain: XrefChain) -> bytes:
    """Same bytes, with /Encrypt renamed in every trailer: the structure
    (names, numbers, references) can then be read without the key, the way a
    reader sees a password-protected file before authentication. Strings and
    streams stay encrypted (unreadable)."""
    buf = bytearray(data)
    for sec in chain.sections:
        a, b = sec.dict_span
        buf[a:b] = re.sub(rb"/Encrypt(?![A-Za-z0-9#_.\-])", b"/Encrypx", bytes(buf[a:b]))
    return bytes(buf)


def open_pdf(data: bytes) -> OpenedPdf:
    """Open with pikepdf; password-protected files are opened structure-only.

    Raises FileDataError when the bytes are not a readable PDF.
    """
    import pikepdf

    chain = read_xref_chain(data)
    try:
        pdf = pikepdf.open(io.BytesIO(data))
    except pikepdf.PasswordError:
        if chain is None:
            raise FileDataError(OPEN_FAILED) from None
        try:
            pdf = pikepdf.open(io.BytesIO(_without_encrypt(data, chain)))
        except Exception:
            # e.g. the catalog sits in an encrypted object stream
            return OpenedPdf(None, True, chain)
        _touch(pdf)
        return OpenedPdf(pdf, True, chain)
    except Exception:
        raise FileDataError(OPEN_FAILED) from None
    _touch(pdf)
    if any(_REBUILT in w for w in pdf.get_warnings()):
        chain = None
    return OpenedPdf(pdf, False, chain)


def page_count(pdf) -> int:
    """/Count of the page tree root (what MuPDF reports); 0 if unreadable."""
    if pdf is None:
        return 0
    try:
        return int(pdf.Root.Pages.Count)
    except Exception:
        return 0


def xref_length(opened: OpenedPdf) -> int:
    if opened.chain is not None:
        return opened.chain.xref_len
    pdf = opened.pdf
    if pdf is None:
        return 0
    try:
        size = int(pdf.trailer.get("/Size", 0))
    except Exception:
        size = 0
    top = 0
    for obj in pdf.objects:
        try:
            top = max(top, obj.objgen[0])
        except Exception:
            continue
    return max(size, top + 1)


# ---------------------------------------------------------------------------
# Text strings (Info dictionary)
# ---------------------------------------------------------------------------

def text_string(obj) -> str:
    """Decode a PDF text string like MuPDF: UTF-16BE/LE or UTF-8 by BOM,
    else PDFDocEncoding. Non-string values give ''."""
    import pikepdf

    if not isinstance(obj, pikepdf.String):
        return ""
    raw = bytes(obj)
    if raw[:2] == b"\xfe\xff":
        return raw[2:].decode("utf-16-be", errors="replace")
    if raw[:2] == b"\xff\xfe":
        return raw[2:].decode("utf-16-le", errors="replace")
    if raw[:3] == b"\xef\xbb\xbf":
        return raw[3:].decode("utf-8", errors="replace")
    return raw.decode("pdfdoc", errors="replace")


# ---------------------------------------------------------------------------
# Object sources (JavaScript scan)
# ---------------------------------------------------------------------------

def object_sources(pdf):
    """Yield the source of every object in the xref (stream objects: their
    dictionary only), as PDF syntax."""
    import pikepdf

    if pdf is None:
        return
    for obj in pdf.objects:
        try:
            if obj is None:
                continue
            if isinstance(obj, pikepdf.Stream):
                yield obj.stream_dict.unparse(resolved=True).decode("latin-1")
            else:
                yield obj.unparse(resolved=True).decode("latin-1")
        except Exception:
            continue


# ---------------------------------------------------------------------------
# Rendering (pypdfium2)
# ---------------------------------------------------------------------------

def _repaired_if_damaged(data: bytes) -> bytes:
    """PDFium does not rebuild the xref when a single object offset is wrong
    (the page renders blank); MuPDF did. If qpdf finds the file damaged, render
    qpdf's repaired copy instead."""
    import pikepdf

    try:
        with pikepdf.open(io.BytesIO(data)) as pdf:
            for _obj in pdf.objects:
                pass
            if not any("damaged" in w or _REBUILT in w for w in pdf.get_warnings()):
                return data
            out = io.BytesIO()
            pdf.save(out)
            return out.getvalue()
    except Exception:
        return data


def render_pages_jpeg(data: bytes, dpi: int, max_pages: int) -> list[bytes]:
    """Rasterize the first ``max_pages`` pages at ``dpi``, RGB, as JPEG bytes
    (quality 95, 4:4:4, like the previous PyMuPDF pipeline)."""
    import pypdfium2 as pdfium

    data = _repaired_if_damaged(data)
    try:
        doc = pdfium.PdfDocument(data)
    except pdfium.PdfiumError as exc:
        if "password" in str(exc).lower():
            opened = open_pdf(data)
            try:
                if page_count(opened.pdf) > 0:
                    raise ValueError(ENCRYPTED) from None
            finally:
                opened.close()
            return []
        raise FileDataError(OPEN_FAILED) from None
    out: list[bytes] = []
    try:
        for i in range(min(len(doc), max_pages)):
            try:
                page = doc[i]
            except pdfium.PdfiumError:
                # the page tree promises more pages than it has
                raise IndexError(f"page {i} not in document") from None
            try:
                bitmap = page.render(scale=dpi / 72, rev_byteorder=True)
                img = bitmap.to_pil().convert("RGB")
            finally:
                page.close()
            buf = io.BytesIO()
            # quality 95 and 4:4:4 chroma, as MuPDF wrote the page JPEGs
            img.save(buf, format="JPEG", quality=95, subsampling=0)
            out.append(buf.getvalue())
    finally:
        doc.close()
    return out


# ---------------------------------------------------------------------------
# Embedded images (pikepdf)
# ---------------------------------------------------------------------------

def page_images(pdf, page_index: int) -> list:
    """Image XObjects used by a page, in the order MuPDF's get_page_images()
    lists them: the page's (inheritable) /Resources /XObject entries, then
    the images of each Form XObject's own /Resources, recursively; every
    form is scanned at most once."""
    import pikepdf

    page = pdf.pages[page_index].obj
    rsrc = None
    node = page
    for _ in range(64):
        if node is None:
            break
        if "/Resources" in node:
            rsrc = node.Resources
            break
        node = node.get("/Parent")
    found: list = []
    if rsrc is None:
        return found
    tracer: list = []

    def scan(res) -> bool:
        xobj = res.get("/XObject") if isinstance(res, pikepdf.Dictionary) else None
        if not isinstance(xobj, pikepdf.Dictionary):
            return True
        for _name, val in xobj.items():
            if isinstance(val, (pikepdf.Dictionary, pikepdf.Stream)) and val.get("/Subtype") == "/Image":
                found.append(val)
        for _name, val in xobj.items():
            if not isinstance(val, (pikepdf.Dictionary, pikepdf.Stream)):
                continue
            sub = val.get("/Resources")
            if sub is None:
                continue
            key = val.objgen[0] if isinstance(val, pikepdf.Stream) else 0
            if key in tracer:
                return False      # circular / repeated form: MuPDF stops here
            tracer.append(key)
            if not scan(sub):
                return False
        return True

    scan(rsrc)
    return found


def _png_bytes(img) -> bytes:
    """PNG as MuPDF writes it (8-bit, no row filter, default zlib level,
    a pHYs chunk): the byte size decides the > 1 KiB asset filter in
    correlate_documents, so it must match what PyMuPDF used to extract."""
    import struct
    import zlib

    if img.mode not in ("L", "RGB"):
        raise ValueError(f"unexpected mode {img.mode}")
    w, h = img.size
    stride = w * (1 if img.mode == "L" else 3)
    raw = img.tobytes()
    rows = b"".join(b"\x00" + raw[y * stride:(y + 1) * stride] for y in range(h))

    def chunk(kind: bytes, body: bytes) -> bytes:
        return (struct.pack(">I", len(body)) + kind + body
                + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF))

    color_type = 0 if img.mode == "L" else 2
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, color_type, 0, 0, 0))
            + chunk(b"pHYs", struct.pack(">IIB", 3780, 3780, 1))
            + chunk(b"IDAT", zlib.compress(rows, 6))
            + chunk(b"IEND", b""))


def _filters(image) -> list[str]:
    import pikepdf

    f = image.get("/Filter")
    if f is None:
        return []
    if isinstance(f, pikepdf.Array):
        return [str(x) for x in f]
    return [str(f)]


def extract_image_bytes(image) -> bytes:
    """The image as PyMuPDF's extract_image() gave it: JPEG / JPEG 2000 data
    as stored, anything else decoded to 8-bit gray or RGB and written as PNG.

    One deliberate difference: PyMuPDF re-encoded CMYK JPEGs (without a
    mask) with inverted channels, which Pillow decodes as an all-black
    image, so every such image hashed to 0 and "matched" any other blank
    asset. The stored JPEG is used instead."""
    from PIL import Image
    from pikepdf import PdfImage

    pim = PdfImage(image)
    filters = _filters(image)
    if filters and filters[-1] in ("/DCTDecode", "/JPXDecode"):
        buf = io.BytesIO()
        pim.extract_to(stream=buf)
        return buf.getvalue()

    img = pim.as_pil_image()
    if img.mode == "1":
        img = img.convert("L")
    elif img.mode == "P":
        base = "RGB"
        cs = image.get("/ColorSpace")
        try:
            if str(cs[0]) == "/Indexed" and str(cs[1]) in ("/DeviceGray", "/CalGray", "/G"):
                base = "L"
        except Exception:
            pass
        img = img.convert(base)
    elif img.mode in ("I;16", "I;16B", "I;16L"):
        raw = image.read_bytes()   # big-endian 16-bit samples: keep the high byte
        img = Image.frombytes("L", img.size, raw[0::2][: img.size[0] * img.size[1]])
    elif img.mode not in ("L", "RGB"):
        img = img.convert("RGB")
    return _png_bytes(img)
