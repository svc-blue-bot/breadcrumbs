# Breadcrumbs design rules

The site is for readers who may not be technical: recruiters, clients and people new to DFIR. It should read like an illustrated field notebook, not a hacker site and not an AI-generated landing page.

The test for any change: would this exist if nobody had seen a template or an AI-generated site before? If it only exists because "sites have one of these", cut it.

## 1. A ruled sheet
Pages are one framed sheet on a dark slate surround, divided by thin rules. Posts sit in a ruled grid, each with its own line drawing. Below the grid, every post is listed by topic. The structure is inspired by digital gardens such as garden.bradwoods.io. The drawings, colours and content are our own, so don't copy anyone else's artwork.

## 2. Ban list (common AI-UI defaults)
No Inter, Geist or Roboto as the brand face. No violet, indigo or purple-to-blue accents, and no gradients. No rounded cards, soft shadows, pill badges, glassmorphism or glow. No uppercase "eyebrow" labels above headings. No primary + outline button pairs. No coloured one-side borders. No emoji or icon sets. No arrows tacked onto links. No hacker cliches: hooded figures, green-on-black code, padlocks.

## 3. Drawings
Each post has a drawing in `_includes/plate.html`, picked by the post's file name. It should show the idea in that post: the sand timer for exams, the part-missing fingerprint for what artefacts don't prove. Ink lines, hatching for shade, and one touch of the section colour. A post without its own drawing gets the dotted trail, so nothing breaks.

## 4. Exact tokens, few of them
One type family: Atkinson Hyperlegible, Next for reading and Mono for headings and menus. Colours: warm paper, near-black ink, slate band, one muted grey-brown, one rule colour, and one colour per section (red Articles, green Lab write-ups, blue Reference). Dark mode follows the device and uses the same structure.

## 4b. Finding your way
A plain text menu and a "Home / Section" trail on every post. Beside each post is a trail of crumbs: its headings, or other posts in that section if it has none. On phones it collapses above the post. Labels are plain English ("Cloud", not "ai-agents"). Every post shows its date and reading time.

## 5. Credentials are real artefacts
Badges are the issuers' own images, linked to verification where it exists. No made-up badges or someone else's credential. Where an image isn't available yet, use the issuer's logo or a plain text tile.

## 6. Works without the extras
No JavaScript. Everything readable on a phone with no sideways scrolling.

## 7. The writing carries it
See STYLE.md.

Sources: [Anti AI slop ban list](https://github.com/Laith0003/ux-skill/wiki/Anti-AI-slop-ban-list), [Spot the slop](https://world.hey.com/kostac/spot-the-slop-a-ui-designer-s-guide-to-fixing-ai-defaults-4c448c9c), [AI slop fonts and gradients](https://www.925studios.co/blog/ai-slop-design-tells), [Why every AI-built website looks the same](https://dev.to/alanwest/why-every-ai-built-website-looks-the-same-blame-tailwinds-indigo-500-3h2p), [7 signs a UI has been vibe coded](https://www.thefountaininstitute.com/blog/signs-vibe-coded-ui).
