---
title: "No Favourite Weapon: Staying Adaptable in DFIR"
date: 2026-11-28
source: WRITE
kind: method
summary: "Musashi, a KAPE run that falls over, and knowing what you need before you pick a tool."
---

Miyamoto Musashi wrote *The Book of Five Rings* in 1645. It's a book about sword fighting. One line in it has stuck with me more than most DFIR advice has:

> "You should not have a favourite weapon."
> (Musashi, *The Book of Five Rings*, trans. Victor Harris)

He goes on to say that knowing one weapon too well is as much a fault as not knowing it well enough.

Most of us learn DFIR through tools: KAPE, the EZ Tools, Volatility, Velociraptor. That's fine. The problem is that "collect the triage package" slowly becomes "run KAPE" in your head, and you don't notice until KAPE fails.

Say you have an image of a virtual machine. You mount it, point KAPE at it, and get NTFS errors. The raw reads of the $MFT, $J and registry hives fail. It's tempting to keep re-mounting and re-running. The better question is what you actually need. You need the event logs, the registry hives, Prefetch, and the $MFT and $J if you can get them. KAPE is one way to collect those.

Velociraptor is another. Its triage artifact collects the same kind of target lists. Older versions call it `Windows.KapeFiles.Targets`. Newer versions use `Windows.Triage.Targets`, which you import separately. Velociraptor reads NTFS with its own parser, and it can work on a dead disk image. If that also fails, The Sleuth Kit can pull files straight out of the image, and so can FTK Imager.

Swapping tools only helps if you know why the first one failed:

- A damaged volume needs a parser that copes with damage.
- A mounting problem might just need the image mounted another way.
- If the data isn't on the disk at all, no tool will find it, and the report has to say so.

Musashi lists nine principles, and one of them is *perceive those things which cannot be seen*. I read that as: look past the error message to whatever caused it.

Knowing when to give up on the first tool is a judgement call, and it's easy to stay too long. It's a similar call to [deciding how far to chase an IOC in a ransomware job]({{ '/the-soc-ioc-trap' | relative_url }}).

Another of the nine principles is *do nothing which is of no use*. Don't run every tool you own against the image. Each tool should answer a question you can name.

The last one I'll use is *the Way is in training*. The time to practise this is in a lab. Break an image on purpose and see which tools still work. Learn what KAPE actually does underneath, so you know what you're replacing when it stops working.

---

**Sources**

- Miyamoto Musashi, *The Book of Five Rings* (1645), trans. Victor Harris (1974)
- [Windows.KapeFiles.Targets](https://docs.velociraptor.app/artifact_references/pages/windows.kapefiles.targets/), Velociraptor artifact reference
- [Windows.Triage.Targets](https://triage.velocidex.com/docs/windows.triage.targets/), Velocidex
- [Dead disk forensics](https://docs.velociraptor.app/docs/forensic/deaddisk/), Velociraptor documentation
- [KAPE](https://www.kroll.com/en/services/cyber-risk/incident-response-litigation-support/kroll-artifact-parser-extractor-kape), Kroll
