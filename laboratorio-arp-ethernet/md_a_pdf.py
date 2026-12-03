#!/usr/bin/env python3
"""
Conversor Markdown -> PDF en Python puro (sin dependencias ni red).

Genera un PDF multipagina valido (PDF 1.4) con fuentes base-14 (Helvetica /
Courier), pensado para los entregables del laboratorio. Soporta:
  - Encabezados #, ##, ###
  - Parrafos con ajuste de linea (word wrap)
  - Listas con - o * y listas numeradas
  - Bloques de codigo ``` ``` (fuente monoespaciada, fondo gris)
  - Tablas Markdown | a | b | (render monoespaciado, se respeta su ancho)
  - Enfasis **negrita** (se limpia el marcado; se renderiza en negrita basica)
  - Reglas horizontales ---

No pretende ser un motor completo de Markdown; cubre lo que usan los informes.

Uso:  python3 md_a_pdf.py entrada.md [salida.pdf]
"""
import sys, re

# ---------------------------------------------------------------- PDF low level
class PDF:
    def __init__(self, width=595, height=842, margin=50):
        self.w, self.h, self.margin = width, height, margin
        self.pages = []          # cada pagina: lista de operadores de contenido
        self.cur = []
        self.y = height - margin
        self.pages.append(self.cur)

    def _newpage(self):
        self.cur = []
        self.pages.append(self.cur)
        self.y = self.h - self.margin

    def ensure(self, needed):
        if self.y - needed < self.margin:
            self._newpage()

    def _esc(self, s):
        return s.replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")

    def text(self, s, size=11, font="F1", indent=0, leading=None, fill=None):
        leading = leading or (size + 3)
        self.ensure(leading)
        x = self.margin + indent
        if fill:  # rectangulo de fondo (para bloques de codigo)
            r,g,b = fill
            self.cur.append(f"{r} {g} {b} rg")
            self.cur.append(f"{self.margin-2} {self.y-size+1} {self.w-2*self.margin+4} {leading} re f")
            self.cur.append("0 0 0 rg")
        self.cur.append("BT")
        self.cur.append(f"/{font} {size} Tf")
        self.cur.append(f"{x} {self.y - size} Td")
        self.cur.append(f"({self._esc(s)}) Tj")
        self.cur.append("ET")
        self.y -= leading

    def gap(self, h):
        self.ensure(h); self.y -= h

    def rule(self):
        self.ensure(10)
        self.cur.append(f"0.6 0.6 0.6 RG 1 w {self.margin} {self.y} m {self.w-self.margin} {self.y} l S 0 0 0 RG")
        self.y -= 10

    def build(self):
        objs = []
        font_f1 = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
        font_f2 = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>"
        font_f3 = b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>"
        kids, page_objs, content_objs = [], [], []
        # object numbering: 1=catalog 2=pages 3..=fonts, then pages+contents
        n_f1, n_f2, n_f3 = 3, 4, 5
        next_obj = 6
        for content in self.pages:
            stream = ("\n".join(content)).encode("latin-1", "replace")
            c_obj = next_obj; next_obj += 1
            p_obj = next_obj; next_obj += 1
            content_objs.append((c_obj, stream))
            page = (f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {self.w} {self.h}] "
                    f"/Resources << /Font << /F1 {n_f1} 0 R /F2 {n_f2} 0 R /F3 {n_f3} 0 R >> >> "
                    f"/Contents {c_obj} 0 R >>").encode()
            page_objs.append((p_obj, page))
            kids.append(f"{p_obj} 0 R")
        catalog = b"<< /Type /Catalog /Pages 2 0 R >>"
        pages = (f"<< /Type /Pages /Kids [{' '.join(kids)}] /Count {len(kids)} >>").encode()

        table = {1: catalog, 2: pages, n_f1: font_f1, n_f2: font_f2, n_f3: font_f3}
        for c_obj, stream in content_objs:
            table[c_obj] = b"<< /Length %d >>\nstream\n%s\nendstream" % (len(stream), stream)
        for p_obj, page in page_objs:
            table[p_obj] = page

        out = bytearray(b"%PDF-1.4\n")
        offsets = {}
        for num in sorted(table):
            offsets[num] = len(out)
            out += (f"{num} 0 obj\n").encode() + table[num] + b"\nendobj\n"
        xref_pos = len(out)
        maxn = max(table)
        out += (f"xref\n0 {maxn+1}\n").encode()
        out += b"0000000000 65535 f \n"
        for num in range(1, maxn+1):
            if num in offsets:
                out += (f"{offsets[num]:010d} 00000 n \n").encode()
            else:
                out += b"0000000000 65535 f \n"
        out += (f"trailer\n<< /Size {maxn+1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF").encode()
        return bytes(out)

# ---------------------------------------------------------------- MD -> layout
def wrap(text, max_chars):
    words = text.split()
    lines, cur = [], ""
    for w in words:
        if len(cur) + len(w) + (1 if cur else 0) <= max_chars:
            cur = (cur + " " + w) if cur else w
        else:
            if cur: lines.append(cur)
            cur = w
    if cur: lines.append(cur)
    return lines or [""]

# Caracteres fuera de latin-1 (o ambiguos) que el PDF base-14 no dibuja bien.
_NONLATIN = {
    "\u2013": "-", "\u2014": "-",      # en/em dash
    "\u2019": "'", "\u2018": "'",      # comillas simples tipograficas
    "\u201c": '"', "\u201d": '"',      # comillas dobles tipograficas
    "\u2265": ">=", "\u2264": "<=",    # >= / <=
    "\u2192": "->", "\u2190": "<-",    # flechas
    "\u2026": "...",                   # puntos suspensivos
    "\u00b7": "*", "\u2022": "*",      # bullets / punto medio
    "\u00d7": "x",                     # multiplicacion
    "\u2713": "Si", "\u2714": "Si",    # check marks -> "Si"
    "\u2717": "No", "\u2718": "No",    # cross marks -> "No"
    "\u2194": "<->",                   # left-right arrow
    "\u2191": "^", "\u2193": "v",      # up/down arrows
}
def _fix_chars(s):
    for k, v in _NONLATIN.items():
        s = s.replace(k, v)
    return s

def clean_inline(s):
    s = _fix_chars(s)
    s = re.sub(r"\*\*(.+?)\*\*", r"\1", s)      # **bold**
    s = re.sub(r"`(.+?)`", r"\1", s)            # `code`
    s = re.sub(r"\[(.+?)\]\((.+?)\)", r"\1 (\2)", s)  # [txt](url) -> txt (url)
    return s

def render(md, pdf):
    lines = md.split("\n")
    i = 0
    CODE_W = 92   # chars por linea en bloques Courier 8pt dentro del ancho util
    while i < len(lines):
        line = lines[i].rstrip("\n")
        # bloque de codigo / tabla cruda
        if line.strip().startswith("```"):
            i += 1
            pdf.gap(2)
            while i < len(lines) and not lines[i].strip().startswith("```"):
                raw = _fix_chars(lines[i].replace("\t", "    "))
                for seg in (raw[j:j+CODE_W] for j in range(0, max(len(raw),1), CODE_W)):
                    pdf.text(seg or " ", size=8, font="F3", leading=11, fill=(0.94,0.94,0.94))
                i += 1
            pdf.gap(4)
            i += 1
            continue
        # tabla markdown
        if line.strip().startswith("|") and "|" in line.strip()[1:]:
            block = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                block.append(lines[i].rstrip()); i += 1
            pdf.gap(2)
            for row in block:
                # saltar la fila separadora |---|---|
                if re.match(r"^\s*\|[\s:|-]+\|\s*$", row):
                    continue
                cells = [clean_inline(c.strip()) for c in row.strip().strip("|").split("|")]
                txt = " | ".join(cells)
                for seg in (txt[j:j+CODE_W] for j in range(0, max(len(txt),1), CODE_W)):
                    pdf.text(seg, size=8, font="F3", leading=11)
            pdf.gap(4)
            continue
        # encabezados
        if line.startswith("### "):
            pdf.gap(4); pdf.text(clean_inline(line[4:]), size=12, font="F2", leading=16)
        elif line.startswith("## "):
            pdf.gap(6); pdf.text(clean_inline(line[3:]), size=14, font="F2", leading=19)
        elif line.startswith("# "):
            pdf.gap(6); pdf.text(clean_inline(line[2:]), size=18, font="F2", leading=24)
        elif line.strip() in ("---", "***", "___"):
            pdf.rule()
        elif re.match(r"^\s*[-*] ", line):
            content = clean_inline(re.sub(r"^\s*[-*] ", "", line))
            for k, seg in enumerate(wrap(content, 95)):
                pdf.text(("- " if k == 0 else "  ") + seg, size=10, indent=10, leading=14)
        elif re.match(r"^\s*\d+\. ", line):
            content = clean_inline(line.strip())
            for k, seg in enumerate(wrap(content, 95)):
                pdf.text(seg if k == 0 else "   " + seg, size=10, indent=10, leading=14)
        elif line.strip().startswith(">"):
            content = clean_inline(line.strip().lstrip(">").strip())
            for seg in wrap(content, 92):
                pdf.text("  " + seg, size=10, font="F1", leading=14, fill=(0.96,0.96,0.90))
        elif line.strip() == "":
            pdf.gap(5)
        else:
            for seg in wrap(clean_inline(line), 98):
                pdf.text(seg, size=10, leading=14)
        i += 1

def main(src, dst=None):
    dst = dst or (src.rsplit(".",1)[0] + ".pdf")
    with open(src, encoding="utf-8") as f:
        md = f.read()
    pdf = PDF()
    render(md, pdf)
    data = pdf.build()
    with open(dst, "wb") as f:
        f.write(data)
    print(f"[+] PDF generado: {dst}  ({len(data)} bytes, {len(pdf.pages)} paginas)")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("uso: python3 md_a_pdf.py entrada.md [salida.pdf]"); sys.exit(1)
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
