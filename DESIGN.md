# Breadcrumbs design rules

The test for any change: would this exist if nobody had seen a template or an AI-generated site before? If it only exists because "sites have one of these", cut it.

Slop is defaults nobody overrode, with no author behind them. These rules exist to keep an author behind every choice.

## 1. One signature, not a feature list
The site has one distinctive idea: each post's randomart fingerprint. Don't add a second gimmick next to it (no banners, badges, drills, counters, typing effects). If a new idea is better, it replaces the current one.

## 2. Ornament has to carry information
Decoration must be derived from the content and mean something. The randomart is the SHA-256 of the post's text drawn with OpenSSH's drunken bishop walk, so it changes when the post changes. No ASCII art that is just a picture.

## 3. Pull from the field, not from "tech aesthetic"
Visual language comes from tools a DFIR practitioner actually uses (ssh-keygen output, hashes, plain logs), not from what "hacker" looks like in stock imagery. No green-on-black terminals, scanlines, glitch effects or blinking cursors.

## 4. Ban list
No cards or boxed sections, no coloured one-side borders, no gradients, no shadows, no pill badges, no emoji, no hero tagline, no stats row, no icon set, no "Read more" buttons, no rounded-everything. Lists are lists. Links are underlined text.

## 5. Exact tokens, few of them
Two typefaces: Literata for reading, JetBrains Mono for anything machine-like (dates, code, the randomart, the site name). Colours are Dracula's official palettes, Alucard in light mode and classic Dracula in dark: background, text, muted (comment), rule (selection), link (purple) and one accent (pink) for the randomart and site name. Don't add a value without removing one.

## 6. Links are the navigation
Posts link to each other in the text. Each post lists what it links to and what links to it. The home page is a dated list. No menus, filters or search unless the list stops fitting on a screen.

## 7. Works without the extras
Everything readable with JavaScript off. The randomart is the only script and the page loses nothing important without it.

## 8. The writing carries it
Plain, first-person, Australian spelling. No signposting ("here's the thing", "the thing no one talks about"), no rhythmic triads, no "not X, it's Y", no neat closing aphorisms, no headings a short piece doesn't need.

Sources this draws on: [Anti AI slop ban list](https://github.com/Laith0003/ux-skill/wiki/Anti-AI-slop-ban-list), [Impeccable anti-patterns](https://www.mintlify.com/pbakaus/impeccable/concepts/anti-patterns), [Spot the slop](https://world.hey.com/kostac/spot-the-slop-a-ui-designer-s-guide-to-fixing-ai-defaults-4c448c9c), [AI slop web design guide](https://www.925studios.co/blog/ai-slop-web-design-guide), and Loss et al., "The drunken bishop: An analysis of the OpenSSH fingerprint visualization algorithm".
