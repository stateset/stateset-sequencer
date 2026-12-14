"""Render the 0.11.0 papers to self-contained HTML and A4 PDF with Python Markdown and Playwright."""
import argparse
from html import escape
import json
from pathlib import Path
import re
from zipfile import ZipFile

import markdown
from playwright.sync_api import sync_playwright


HERE = Path(__file__).resolve().parent
MARK = """<svg viewBox="0 0 32 32" aria-hidden="true" fill="currentColor">
<path d="M1 9 16 1 31 9 16 17Z M1 16 5 14 16 20 27 14 31 16 16 24Z M1 23 5 21 16 27 27 21 31 23 16 31Z"/>
</svg>"""


def cover_art(yellow):
    """Draw the two schematic marks with common geometry."""
    if yellow:
        nodes = [(120, 21), (65, 85), (175, 85), (32, 144), (98, 144), (142, 144), (208, 144)]
        nodes.extend((18 + 29 * i, 208) for i in range(8))
        edges = [((i - 1) // 2, i) for i in range(1, len(nodes))]
    else:
        nodes = [(28, 48), (190, 25), (216, 174), (57, 205), (118, 114)]
        edges = [(0, 1), (1, 2), (2, 3), (3, 0)] + [(i, 4) for i in range(4)]
    art = '<svg viewBox="0 0 245 238" aria-hidden="true" fill="none" stroke="var(--ink)">'
    for i in range(12):
        art += f'<path opacity=".12" d="M10 {12 + i * 19}h225M{14 + i * 19} 6v225"/>'
    for i, j in edges:
        x, y = nodes[i]
        a, b = nodes[j]
        art += f'<path stroke-width="1.6" d="M{x} {y}L{a} {b}"/>'
    for i, (x, y) in enumerate(nodes):
        if not yellow and i == 4:
            art += '<rect x="101" y="97" width="34" height="34" rx="4" fill="var(--ink)"/>'
            art += '<path d="M109 108h18M109 114h18M109 120h12" stroke="var(--cover)" stroke-width="2"/>'
            continue
        r = 7 if yellow else 12
        if not yellow or i == 0:
            art += f'<circle cx="{x}" cy="{y}" r="{r+6}" stroke-width=".7"/>'
        fill = 'var(--ink)' if (i <= 2 if yellow else i != 3) else 'var(--cover)'
        art += f'<circle fill="{fill}" cx="{x}" cy="{y}" r="{r}" stroke-width="2"/>'
    return art + '</svg>'


def figure(art, height, caption):
    return (f'<figure><svg role="img" aria-label="{escape(caption)}" viewBox="0 0 670 {height}">'
            f'{art}</svg><figcaption>{escape(caption)}</figcaption></figure>')


def paths():
    parts = []
    for y, a, b in [(29, 'PostgreSQL transaction', 'Operator receipt'),
                    (99, 'Validator committee', 'Certified decision')]:
        parts.append(f'<path d="M142 64H173V{y}H215M430 {y}H473" stroke="var(--accent)" '
                     'fill="none" stroke-width="1.8"/>')
        for x in [215, 473]:
            parts.append(f'<path d="M{x-8} {y-5}l8 5 -8 5Z" fill="var(--accent)"/>')
        for x, w, name in [(215, 215, a), (473, 195, b)]:
            parts.append(f'<rect x="{x}" width="{w}" y="{y-23}" height="46" rx="5" fill="var(--wash)"/>'
                         f'<text x="{x+w/2}" y="{y+5}" text-anchor="middle" font-weight="bold">{name}</text>')
    parts.append('<rect x="0" y="41" width="142" height="46" fill="var(--ink)" rx="5"/>'
                 '<text x="71" y="69" text-anchor="middle" fill="white">Signed event</text>')
    return figure(''.join(parts), 130, 'Figure 1. Each deployment establishes order using its own authority.')


def trees():
    parts = []
    for row, indices in enumerate([[0, 1, 2, 3, 4, 5, None, None], [0, 2, 4, 5]]):
        y = 23 + row * 50
        title = ['All decisions', 'Accepted events'][row]
        parts.append(f'<text x="2" y="{y+5}" font-weight="bold">{title}</text>')
        for i, index in enumerate(indices):
            x = 146 + i * 65
            fill = '#ffdf76' if index in (1, 3) else '#e9efec' if index is not None else '#fbfaf6'
            text = f'i = {index}' if index is not None else 'pad'
            parts.append(f'<rect x="{x}" y="{y-17}" width="57" height="34" rx="4" stroke="#c4bca7" fill="{fill}"/>'
                         f'<text x="{x+28.5}" y="{y+5}" text-anchor="middle">{text}</text>')
    return figure(''.join(parts), 94, 'Figure 1. The highlighted decisions have no accepted stream position.')


def latency():
    """Use the measured maximum applied height, aligned at the restart request."""
    parts = []
    for n in [0, 25, 50, 75, 100]:
        y = 163 - n * 1.21
        parts.append(f'<path d="M44 {y}H643" stroke="var(--rule)"/>'
                     f'<text x="33" y="{y+5}" text-anchor="end">{n}</text>')
    for t in range(0, 21, 5):
        parts.append(f'<text x="{44+t*29.95}" y="183" text-anchor="middle">{t} s</text>')
    with ZipFile(HERE / "measurements/outages.zip") as z:
        for name, color, x in [('standard', '#1553a8', 350), ('directed-responsive', '#007965', 472)]:
            trial = json.loads(z.read(name + '/voter-3.json'))
            points = []
            for sample in trial["samples"]:
                t = (sample["elapsedMs"] - trial["boundaries"]["restartRequestedMs"]) / 1000
                if not 0 <= t <= 20:
                    continue
                heights = [a["height"] for a in sample["voters"] + sample["unready"] if a]
                if heights:
                    h = max(heights) - trial["outage"]["preRestartVerifiedHeight"]
                    assert 0 <= h <= 110
                    points.append(f'{44+t*29.95:.2f},{163-h*1.21:.2f}')
            parts.append(f'<polyline stroke="{color}" stroke-width="3" fill="none" points="{" ".join(points)}"/>'
                         f'<path d="M{x} 14h20" stroke="{color}" stroke-width="3"/>'
                         f'<text x="{x+28}" y="18" fill="{color}">{name.capitalize()}</text>')
    return figure(''.join(parts), 189, 'Figure 2. Highest observed committed height minus the last verified height '
                  'before restart, in blocks. Time starts at the restart request. Each trial has its own baseline.')


def md(source):
    return markdown.markdown(source, extensions=['tables', 'fenced_code'])


def document(name):
    yellow = name == 'yellowpaper'
    kind = 'Protocol yellow paper' if yellow else 'Technical whitepaper'
    text = (HERE / f'{name}.md').read_text(encoding='utf-8')
    pieces = re.split(r'^## (\d+) (.+)$', text, flags=re.MULTILINE)
    intro = pieces[0].strip().split('\n\n')
    sections = list(zip(pieces[1::3], pieces[2::3], pieces[3::3]))
    header = f"""<header><a href="#cover" class="brand">{MARK} StateSet <small>Sequencer</small></a>
    <div class="ref">{kind}</div></header>"""
    nav = ''.join(f'<a href="#s{num}"><span>{num}</span>{escape(title)}</a>' for num, title, _ in sections)
    subtitle = escape(intro[2])
    abstract = md('\n\n'.join(intro[3:-1]))
    companion = md(intro[-1]).replace('.md"', '.html"')
    cover = f"""<section class="sheet cover" id="cover">{header}
    <div class="hero"><h1>StateSet <br>Sequencer</h1>{cover_art(yellow)}</div>
    <div class="subtitle">{subtitle}</div><div class="abstract">{abstract}</div>
    <div class="adjacent">{companion}</div>
    <div class="contents"><h2>Contents</h2><nav class="links">{nav}</nav></div>
    <footer><span>0.11.0 candidate</span><span>14 December 2026</span></footer></section>"""
    pages = [cover]
    diagrams = {"paths": paths, "trees": trees, "latency": latency}
    for num, title, body in sections:
        content = md(body)
        content = re.sub(r'<!-- figure:(\w+) -->', lambda m: diagrams[m[1]](), content)
        foot = (f'<footer><a href="#cover">Contents</a><span>0.11.0 candidate · 3fbee4b</span>'
                f'<b>{int(num)+1:02} / {len(sections)+1:02}</b></footer>')
        pages.append(f'<section id="s{num}" class="sheet">{header}<article>'
                     f'<span class="label">Section {num}</span><h2>{escape(title)}</h2>{content}'
                     f'</article>{foot}</section>')
    css = (HERE / 'print.css').read_text(encoding='utf-8')
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>StateSet Sequencer · {kind} · 0.11.0</title>
<style>{css}</style></head><body class="{name}"><main>{''.join(pages)}</main></body></html>"""

def render(browser, name):
    page = browser.new_page()
    page.emulate_media(media='print')
    page.set_content(document(name))
    page.evaluate('document.fonts.ready')
    # Give each section its own folio, with the same type scale whenever it fits.
    sizes = page.evaluate("""() => Array.from(document.querySelectorAll('.sheet')).map(p => {
        const a = p.querySelector('article');
        function room() {
            return p.getBoundingClientRect().bottom - p.querySelector('footer').getBoundingClientRect().bottom;
        }
        if(!a) return [0,room()];
        let size = 18;
        do {
            a.style.setProperty('--size',size+'px');
            if(room() >= 44) break;
            size -= .25;
        } while(size >= 14);
        return [size, room()];
    })""")
    print(name, sizes)
    if min(row[1] for row in sizes) < 40:
        raise ValueError('A section overflows the page')
    (HERE / f'{name}.html').write_text(page.content() + '\n', encoding='utf-8')
    # Keep navigation and public references in the PDF without file-system URLs.
    page.evaluate("""() => {
        for(const link of Array.from(document.links)) {
            if (!/^(#|https:)/.test(link.getAttribute('href'))) link.removeAttribute('href');
        }
    }""")
    page.pdf(path=str(HERE / f'{name}.pdf'), prefer_css_page_size=True, print_background=True,
             tagged=True, outline=True)
    page.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--chromium', help='optional Chromium executable path')
    args = parser.parse_args()
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=args.chromium)
        try:
            for paper in ['whitepaper', 'yellowpaper']:
                render(browser, paper)
        finally:
            browser.close()
