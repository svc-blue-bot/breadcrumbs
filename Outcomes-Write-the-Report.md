---
title: "Outcomes Write the Report. Decisions Shape the Craft."
date: 2025-12-09
source: WRITE
kind: method
summary: "Judging incident calls by decision quality rather than outcome."
---

Some nights the incident isn't in the SIEM, it's in my head.

I'll be halfway through something trivial and my brain pops up with: "Hey, remember that incident where you completely missed the obvious thing? Let's replay that. In ridiculous detail. Again."

If you've been doing cyber for a while, you probably know the feeling. One missed IOC, one rushed choice, and you're back to *I should've seen that, why didn't I connect those dots?* It's not a fun place, and the fact that it starts to feel normal is its own problem.

For a long time I graded incidents in my head very simply. If it was contained quickly, we made good decisions. If it blew out, somebody messed up. That logic looks tidy on a "Lessons Learned" slide, and real incidents kept ruining it.

I've watched teams do everything reasonably right and still get smashed by some quirk in the environment nobody knew about. I've also watched corners get cut and conclusions jumped to on a feeling, with nothing going wrong that time, so the risky reasoning never got talked about. And there are the reviews where the result looks bad, but when you wind back to the decision point and look only at what they knew then, it's hard to honestly say you'd have done anything different.

At some point it landed for me, not dramatically, more as a slow, annoying realisation:

>What I should be grading is the decision, at the moment it was made.

And judged on what was known then, rather than the hindsight version you write once you've got full logs, a timeline and two weeks to think about it.

## Working in fog

From the outside people imagine security as a neat puzzle: collect the data, apply the method, get the answer. Most of the time it's more like working in fog. Half the telemetry was never turned on, the rest is noisy or tied to hostnames that got reused three times, and people need a yes or no from you because they have their own decisions to make. You still have to act, whether that's containing now or waiting for one more piece of proof that might make you late.

You can make a solid decision in that fog and still get a painful outcome, and you can make a lazy one and look like a genius because nothing else happened to be going on. Outcome and decision quality are connected, but they aren't the same thing, and a team that only reacts to outcomes drifts into weird habits.

I've seen good analysts freeze up because they're scared of being the one who "got it wrong", even when they know the next technical step. They keep doing "just one more check" before saying what they think, document every tiny detail like a legal defence, and hide behind the tooling ("the platform says X") instead of saying "based on this, I think X is most likely." At the other end is the lucky hero, who makes fast, loose calls a few incidents in a row, gets fine outcomes, and becomes "brilliant under pressure" without anyone looking at the reasoning. One slowly kills confidence and slows the whole response. The other normalises gambling with other people's risk.

## Talking about the decision instead

The teams that feel sane talk about incidents differently. Afterwards they don't jump to who broke it or who saved the day. They ask, "Given what we knew at the time, was this a good decision?" That one question changes the tone. It becomes normal to say "here's what I saw, what I thought it meant, and the bit I wasn't sure about," or "we got a good outcome but that was mostly luck," or "we got hammered, but your call made sense, the visibility gaps were the real problem." That isn't going soft on people. You learn something you can carry forward instead of handing out blame or praise based on how the graph ended up.

None of this is a proper framework, just what I lean on when my brain wants to replay old incidents for the hundredth time. If something went well, I ask whether I'd be comfortable rerunning it ten times the same way, and if probably not, we were lucky and that's worth knowing. When I give feedback, I get people to walk me through their reasoning, especially the assumptions they never wrote down, because that's usually where the interesting stuff is. If I'm making a call on thin data I'll say it's a 60/40 call and explain why I'm choosing it anyway.

Do I still replay old incidents? Of course, usually when I'm trying to sleep. But now I try to ask whether my decision was solid given what I knew, and what I'd change about my process next time, rather than beating myself up as if I was meant to be omniscient. Sometimes the honest answer is "no, that wasn't a good call," and it stings, but it's still the most useful answer to get.

>Outcomes write the report. Decisions shape the craft.
