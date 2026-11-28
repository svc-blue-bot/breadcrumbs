# No Favourite Weapon: Staying Adaptable in DFIR

*28 November 2026 · Method · Mindset*

Miyamoto Musashi wrote *The Book of Five Rings* in 1645, near the end of a life spent fighting duels, by his own account without losing one. It's a book about swordsmanship and strategy, and it has no business being as relevant to incident response as it is. But I keep coming back to it, and one line in particular:

> "You should not have a favourite weapon."
> (Musashi, *The Book of Five Rings*, trans. Victor Harris)

He goes on to say that being over-familiar with one weapon is as much a fault as not knowing it well enough. I think that's one of the most useful things anyone has said about DFIR, and it was written about four hundred years before anyone imaged a hard drive.

## The tool is not the method

Most of us learn this field through tools. You learn KAPE, you learn the EZ Tools, you learn Volatility, you learn Velociraptor. That's fine, and honestly it's the only practical way in. The problem starts when the tool quietly becomes the method. When "collect the triage package" stops meaning *get these artefacts off this host* and starts meaning *run KAPE*.

Because the moment that tool doesn't work, and it will eventually, you find out whether you learned the tool or the job.

## When the usual approach falls over

Here's a situation that comes up more than you'd think. You've got an image of a virtual machine. You mount it, point KAPE at it like you've done a hundred times, and it starts throwing NTFS errors. The raw copies of the $MFT and the locked hives fail. Maybe the image came out of a snapshot mid-write, maybe the virtual disk format is doing something odd, maybe the volume genuinely has damage. Either way, the collection you were relying on isn't happening.

There are two ways to respond to that.

The first is to keep hitting the same wall. Re-mount it, re-run it, try a different switch, Google the error for an hour. We've all done it. It feels like progress because you're busy.

The second is to step back and ask what you actually need. You don't need KAPE. You need the event logs, the registry hives, Prefetch, the $MFT and $J if you can get them, the browser history, the usual triage set. KAPE was just the way you normally get them. So what else can get them?

Velociraptor is a good next option. Its triage artifact (`Windows.KapeFiles.Targets`, or its successor `Windows.Triage.Targets` in newer versions, which is imported separately) collects the same kind of target sets KAPE does, and Velociraptor reads the volume with its own NTFS parser. It can also work against a dead disk image rather than a live endpoint. If that doesn't work either, you go down a level again: pull the hives and logs out directly with The Sleuth Kit, or grab individual files with FTK Imager. Same evidence, different weapon.

He's not against getting good with a sword. He just doesn't want you to be the fighter who can only win with one.

## Understand where the problem actually is

There's a second half to this that's easy to miss. Having a list of backup tools only gets you so far. You also need to understand *why* the first one failed, well enough to choose the right second one.

If KAPE fails because the volume is damaged, a tool with a more forgiving parser might get through. If it fails because of how the image is mounted, mounting it differently might be enough and you never needed another tool at all. If it fails because the evidence genuinely isn't there, no amount of tool-swapping will fix that, and the honest answer goes in the report.

One of Musashi's nine principles is *perceive those things which cannot be seen*. In DFIR terms, I read that as looking past the error message to the thing underneath it. The error says the copy failed. The question is what about this disk, this format, this mount, made it fail. If you don't understand that, you're just swapping tools at random and hoping, which is barely better than hitting the same wall.

## Rhythm and timing

He also talks a lot about timing, about knowing when to change your approach rather than just whether to. That matters in IR too, because we're always working against a clock. The client wants to know if data left. The insurer wants an initial view. The logs you haven't collected yet are rolling over.

So there's a judgement call in all of this. How long do you spend fixing the first approach before you switch? There's no fixed answer, but I think the trap is staying too long because switching feels like admitting the plan didn't work. It didn't work, and that's fine. You're there for the evidence, not the plan.

## Do nothing which is of no use

That's another of the nine principles, and it cuts the other way. Being adaptable doesn't mean running every tool you own against every image just because you can. That's just noise, honestly. Every tool you run should be answering a question you can name.

Which loops back to the same idea. If you know what you need and why, you can pick whatever gets you there. If you only know the tool, you're stuck the moment it stops cooperating.

## The Way is in training

One more from the nine principles: *the Way is in training*. And he ends section after section of the book telling the reader they must study this well. You don't become adaptable in the middle of an incident. You do it beforehand, on the boring days. Collect the same evidence three different ways in your lab. Break an image on purpose and see which tools cope. Learn what your favourite tool is actually doing under the hood, so that when it fails you know what you're replacing.

Have your favourites, we all do. But if KAPE fell over on your next job, would you know what to reach for?

---

**Sources**

- Miyamoto Musashi, *The Book of Five Rings* (1645), trans. Victor Harris (1974)
- [Windows.KapeFiles.Targets](https://docs.velociraptor.app/artifact_references/pages/windows.kapefiles.targets/), Velociraptor artifact reference
- [Windows.Triage.Targets](https://triage.velocidex.com/docs/windows.triage.targets/), Velocidex
- [Dead disk forensics](https://docs.velociraptor.app/docs/forensic/deaddisk/), Velociraptor documentation
- [KAPE](https://www.kroll.com/en/services/cyber-risk/incident-response-litigation-support/kroll-artifact-parser-extractor-kape), Kroll
