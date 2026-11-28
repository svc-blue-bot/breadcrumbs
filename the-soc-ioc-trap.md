---
title: "The SOC IOC Trap in Big Incidents (Like Ransomware)"
date: 2025-12-27
source: WRITE
kind: ransomware
summary: "Why finishing every IOC thread slows you down in a ransomware response."
---

SOC work trains you into a specific kind of integrity. When you see something, you don't guess or leave it unexplained. You chase it until you can say what it is, how it got there, what else it touched, and whether it matters.

Most of the time that habit is a good one. It keeps you honest and stops you writing "looks bad" as if that means anything. But at some point it flips from integrity into compulsion, and you don't notice because it still feels like good work. Then you end up in something like ransomware and your favourite SOC instinct becomes a liability.

IOC work isn't useless. The problem is that SOC teaches you to treat IOCs one way: finish the thread or you're doing it wrong. That's fine when the "incident" is a single phishing execution and a bit of post-click noise. It's a trap when you're up against a moving adversary with time pressure, incomplete telemetry, several hosts and pivots, and people asking for answers that don't exist yet.

Most SOC analysts learn inside a structure that rewards completion. An alert comes in, you investigate, escalate or close, write it up and move on. Even on a deep dive, you want to get to the point where you can say what the cause was, what the chain was, which systems were hit and what the IOC list is, and then put it down. That trains your brain to treat IOCs as the centre of gravity, as if chasing the most suspicious indicator hard enough will collapse the incident into a clean narrative. It's true often enough to become a default belief:

*if I can just explain this IOC properly, the rest will make sense.*

In a major incident that rarely holds. It's less a knot and more a pile of fishing line someone threw into a fan.

## Ransomware punishes thread completion

Ransomware is usually several stories overlapping. Some obviously malicious things aren't what you should look at first, while something that looks low-grade turns out to be the pivot of the day. Old, unrelated infections will still light up your threat brain like a Christmas tree. The environment was messy before the threat actor arrived, too: weird scripts, ancient admin tooling, scanners on stale credentials, and the server that talks to another country every night at 2am for reasons nobody remembers.

So you get dropped into an active response, find an IOC that feels meaningful and go after it properly, across every log source and dataset, hunting first seen and expanding scope to every endpoint that ever touched it. It feels like progress, because you're producing real evidence you can defend with timestamps. Then you look up and realise you've burned the one thing you don't have in ransomware, which is time.

You can do excellent IOC work and still be strategically wrong, because the thing you chose to finish might not change the next decision. Ransomware doesn't care whether your IOC story is complete. It cares whether you contained lateral movement, cut off the access paths that matter, and found the accounts and footholds letting them keep moving. In routine SOC work it's normal to ask "what is this?" In ransomware the more useful question is "what does this change?" Decisions are being made around you while you investigate, often faster than you'd like and on less evidence than feels responsible. If your process is "finish the IOC", you'll keep turning up late to those decisions with beautiful detail about something that might not have mattered.

## Iterate instead

What works in messy incidents is iteration. Follow a lead until you've got what it can realistically give you, stop when it stops paying back, form a working explanation, test it against other sources and come back round. It's less satisfying, because finishing a thread feels like control and iterating feels like admitting you don't have it yet. But watch good responders in big incidents and that's what they're doing. They move on when a path turns into diminishing returns.

MITRE ATT&CK is useful here, less as something to map the report to and more as a way to keep yourself pointed at what moves the incident forward. If you've spent hours proving an IOC and still aren't confident about access, lateral movement, credential theft, persistence and where the attacker is now, you're probably solving the wrong problem first. In ransomware you're chasing attacker capability and momentum more than artefacts. An IOC can feed into that, or it can be dead weight.

"But what if that IOC was the key?" It might be, and that possibility is why people cling to completion. You can picture the post-incident review where someone asks why you didn't chase it. But everything in a major incident is a trade. Four hours on one thread are four hours not spent elsewhere, and that carries risk too, even if nobody asks about it later.

You don't have to abandon the IOC, just chase it differently. Take it in passes. Make the first pass about what it connects to (hosts, users, time window, execution context, anything that corroborates it) rather than a full explanation, then keep building the bigger picture. When you come back to it, you're testing it against a stronger model and can ask questions that separate causal from adjacent. Does it only show up on systems that later show lateral movement? Is it tied to the same credential material? Does it come before the first confirmed remote service use, or after?

I still partly have the IOC-chasing brain, and I doubt you ever lose it if you came up in a SOC. The rule I try to hold now is to follow the trail until it stops changing the incident, then move on, and come back when the IOC can test a hypothesis instead of becoming one. If I have to park a thread, I say so, even if only to myself, and treat it as a trade rather than a failure. [Judging that call by the decision rather than the outcome]({{ '/Outcomes-Write-the-Report' | relative_url }}) helps.

That habit served me well in the SOC, but in a ransomware job it mostly slows you down.
