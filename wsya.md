---
title: "Who's Steering Your Analysis?"
date: 2026-04-11
source: WRITE
kind: method
summary: "Bias, emotion, and keeping more than one hypothesis alive."
---

A lot of investigating an incident is managing yourself. Your bias and your reactions can steer the analysis without you noticing.

I try to keep more than one hypothesis open at a time, because I almost never have complete information.

Things go wrong when one hypothesis starts to feel right. Here's an example of how it happens. You find a credential dumping tool in ShimCache on a server, and the story writes itself: the attacker landed here, dumped LSASS, and moved on. You start reading every later logon as proof. But ShimCache only shows the file was present. There's no Prefetch on the server, because it's turned off, and nothing in the 4688s because process auditing was never enabled. The tool may never have run. Once the story hangs together, you stop asking.

Mistakes are normal in this work. Information is incomplete and the situation keeps changing while you look at it, so early errors grow quickly. If you don't check your own assumptions, they end up deciding where the investigation goes.

Emotions play a part too. I feel relief when something clicks, and pressure when things stop lining up. When a hypothesis feels especially satisfying, I treat that as a reason to slow down and test it harder.

What helps me is writing down what would prove a hypothesis wrong, before I go looking for evidence that it's right. When the evidence stops supporting an explanation, I don't delete it. I park it in the case notes in case it comes back. Bruce Lee's "be like water" is close to how I think about it: keep changing your view as new evidence comes in, and check a feeling against the evidence before acting on it.

This connects to [judging calls by the decision, not the outcome]({{ '/Outcomes-Write-the-Report' | relative_url }}), and to [what your artefacts don't prove]({{ '/what-your-artefacts-dont-prove' | relative_url }}).
