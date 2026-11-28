---
title: "Outcomes Write the Report. Decisions Shape the Craft."
date: 2025-12-09
source: WRITE
kind: method
summary: "Judging incident calls by decision quality, not by outcome."
---

Some nights I replay old incidents in my head. I'll be halfway through something boring and my brain says: "Remember that incident where you missed the obvious thing? Let's go over it again, in detail." One missed IOC or one rushed call, and you're back to *I should have seen that.* It starts to feel normal, which is its own problem.

For a long time I graded incidents in a simple way. If it was contained quickly, we made good decisions. If it blew out, somebody messed up. That's easy to put on a "Lessons Learned" slide, and real incidents kept proving it wrong.

I've seen teams do things properly and still get hurt by something odd in the environment that nobody knew about. I've seen people cut corners and jump to conclusions on a hunch, with nothing going wrong that time, so nobody talked about the risky reasoning. And I've been in reviews where the result looked bad, but when we went back to the moment of the decision and looked only at what they knew then, I couldn't honestly say I'd have done anything different.

It took me a while to see that I should be grading the decision at the moment it was made, on what was known then. The hindsight version, written with full logs and two weeks to think, is a different thing.

## Working with incomplete information

From outside, people picture security as a puzzle. You collect the data, apply the method and get the answer. Most of the time it's more like working in fog. Half the logging was never turned on. The rest is noisy, or tied to hostnames that have been reused three times. People need a yes or no from you because they have their own decisions to make. You still have to act, whether that's containing now or waiting for one more piece of evidence that might make you late.

You can make a sound decision and still get a bad outcome. You can make a lazy one and look like a genius because nothing else happened to be going on. The outcome and the quality of the decision are related, but they aren't the same thing. A team that only reacts to outcomes picks up bad habits.

I've seen good analysts freeze because they're scared of being the one who got it wrong, even when they know the next step. They keep doing one more check before saying what they think, or hide behind the tool ("the platform says X") when they could say "based on this, I think X is most likely". At the other end is the analyst who makes fast, loose calls, gets lucky a few times, and gets called brilliant under pressure without anyone checking the reasoning. The first analyst stops making calls. The second keeps taking risks because nobody checks the reasoning.

## Talking about the decision

The teams that feel sane talk about incidents differently. Afterwards they don't start with who broke it or who saved the day. They ask, "Given what we knew at the time, was this a good decision?" People start saying things like "here's what I saw, what I thought it meant, and what I wasn't sure about", or "we got a good result, but that was mostly luck." You learn more from that than from blaming someone.

None of this is a formal method. It's what I lean on when my brain wants to replay an old incident again. If something went well, I ask whether I'd be comfortable doing it the same way ten more times. If probably not, we were lucky, and that's worth knowing. When I give feedback, I ask people to walk me through their reasoning, especially the assumptions they never wrote down, because that's usually where the useful stuff is. If I'm making a call on thin data, I say it's a 60/40 call and explain why I'm making it anyway.

I still replay old incidents, usually when I'm trying to sleep. Now I try to ask whether my decision was sound given what I knew, and what I'd change about my process next time. Sometimes the honest answer is that it wasn't a good call.
