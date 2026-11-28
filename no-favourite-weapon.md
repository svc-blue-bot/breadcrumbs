---
title: "No Favourite Weapon: Staying Adaptable in DFIR"
date: 2026-11-28
source: WRITE
kind: method
summary: "Musashi, a KAPE run that falls over, and why the tool isn't the method."
---

Miyamoto Musashi wrote *The Book of Five Rings* in 1645, near the end of a life spent fighting duels, by his own account without losing one. It's a book about swordsmanship and strategy, and it's oddly relevant to incident response. One line in particular:

> "You should not have a favourite weapon."
> (Musashi, *The Book of Five Rings*, trans. Victor Harris)

He goes on to say that being over-familiar with one weapon is as much a fault as not knowing it well enough. I think that's one of the most useful things anyone has said about DFIR, and it was written about four hundred years before anyone imaged a hard drive.

Most of us learn this field through tools, and that's fine, it's the only practical way in. The problem starts when the tool becomes the method, when "collect the triage package" stops meaning *get these artefacts off this host* and starts meaning *run KAPE*. The day that tool doesn't work, you find out how much of the job you actually understood.

Take a fairly common situation. You've got an image of a virtual machine, you mount it and point KAPE at it like you've done a hundred times, and it starts throwing NTFS errors. The raw copies of the $MFT and the locked hives fail. Maybe the image came from a snapshot taken mid-write, maybe the virtual disk format is doing something odd, maybe the volume really is damaged. Either way, the collection you were relying on isn't happening.

You can keep hitting the same wall, re-mounting, re-running, trying different switches and googling the error for an hour. We've all done it, and it feels like progress because you're busy. Or you can step back and ask what you actually need. What you actually need is the triage set (event logs, registry hives, Prefetch, the $MFT and $J if you can get them), and KAPE was just how you normally get it.

Velociraptor is a good next option. Its triage artifact (`Windows.KapeFiles.Targets`, or its successor `Windows.Triage.Targets` in newer versions, which is imported separately) collects the same kind of target sets, Velociraptor reads the volume with its own NTFS parser, and it can work against a dead disk image rather than a live endpoint. If that fails too, go down another level and pull the hives and logs out directly with The Sleuth Kit, or grab individual files with FTK Imager. Musashi's fine with you getting good with a sword, he just doesn't want it to be your only one.

A list of backup tools only gets you so far, though. You also need to understand why the first one failed, well enough to pick the right second one. A damaged volume might need a tool with a more forgiving parser, while a mounting problem might just need the image mounted differently. And if the evidence genuinely isn't there, no amount of tool-swapping will fix that, so the honest answer goes in the report. One of Musashi's nine principles is *perceive those things which cannot be seen*, and in DFIR terms I read that as looking past the error message to whatever about this disk, format or mount made it fail. Without that you're swapping tools at random, which is barely better than hitting the same wall.

He also writes a lot about timing, knowing when to change approach rather than just whether to. We're always working against a clock, with people waiting on an initial view and logs rolling over while you work. How long you spend fixing the first approach before switching is a judgement call, and I think the usual mistake is staying too long because switching feels like admitting the plan failed. It did fail, and that's fine. Nobody is grading the plan. The same trade comes up when [deciding how far to chase an IOC in a ransomware job]({{ '/the-soc-ioc-trap' | relative_url }}).

Another of the nine principles cuts the other way: *do nothing which is of no use*. Being adaptable doesn't mean running every tool you own against every image. Every tool you run should be answering a question you can name, and if you know what you need and why, you can pick whatever gets you there.

The last principle I'll lean on is *the Way is in training*, and he ends section after section telling the reader to study this well. You don't become adaptable in the middle of an incident. You do it on the boring days, like breaking an image on purpose in your lab to see which tools cope, and learning what your favourite tool is doing under the hood so you know what you're replacing when it fails.

Have your favourites, we all do. But if KAPE fell over on your next job, would you know what to reach for?

---

**Sources**

- Miyamoto Musashi, *The Book of Five Rings* (1645), trans. Victor Harris (1974)
- [Windows.KapeFiles.Targets](https://docs.velociraptor.app/artifact_references/pages/windows.kapefiles.targets/), Velociraptor artifact reference
- [Windows.Triage.Targets](https://triage.velocidex.com/docs/windows.triage.targets/), Velocidex
- [Dead disk forensics](https://docs.velociraptor.app/docs/forensic/deaddisk/), Velociraptor documentation
- [KAPE](https://www.kroll.com/en/services/cyber-risk/incident-response-litigation-support/kroll-artifact-parser-extractor-kape), Kroll
