---
title: "Are You Born With It?"
date: 2026-12-19
source: WRITE
kind: method
summary: "Chess masters, a VPN log, and how analysts learn to spot what matters."
---

When Chris Sanders was a struggling young analyst, someone told him you're either born with the skills for this job or you're not. He thought that was nonsense. Years later he interviewed nine expert analysts for his doctorate, to work out what they actually do in an investigation.

Psychologists asked a similar question about chess. A beginner sees a board of separate pieces. An expert sees groups of about four, because they've stored so many positions in long-term memory. Chase and Simon argued that this stored knowledge is the difference. Experts have the same short-term memory as everyone else. They're faster because they skip the moves that don't matter.

You can see the same thing in Sanders' study. One analyst, stuck on how the attacker got into a host called Sales2, asked:

> "Does the VPN log show anything for Sales2?"

It had little to do with what they were looking at right then. The analyst had worked a case years earlier where an attacker used similar persistence, and that one had got in through the VPN with stolen credentials.

Stored patterns can also fool you. In another chess study, players got puzzles with a familiar solution and a better, less familiar one. Even strong players got stuck on the familiar one. The very best were less likely to.

In DFIR, that could be seeing PsExec and writing "lateral movement" in your notes. Admins use PsExec too. So turn the hunch into a question. Sanders found that good ones are relevant to the evidence, specific, and answerable with the logs you have.

- Vague: "Is this PsExec bad?"
- Better: "Is there a 7045 for PSEXESVC on the hosts this machine connected to, and has this account used PsExec here before?"

The 7045 tells you the service was installed on the other end. The account history helps you tell an admin from an attacker.

Derek Layder, a sociologist, says something close to this about research. You start with a provisional set of ideas to point you at the right data, then reshape it as the data comes in. If you force your first idea onto the data, you stop learning from it. He calls his approach investigative research, or IR for short.

None of these three wrote about the others. Putting them together is my reading: cases give you the patterns, and questions stop you trusting the wrong one. You can practise both:

- Work different kinds of cases. Sanders points out that consultants tend to see a wider mix of attacks than analysts at one company. Labs and public intrusion reports can fill some of that gap.
- In a lab, write down each question before you run the query. Afterwards, compare your questions with someone else's write-up of the same lab.
- When something looks familiar, write down which case it reminds you of and what would prove you wrong.
- When you learn a tool, write down which questions it can answer.

---

**Sources**

- Chris Sanders, [The Analyst Mindset: A Cognitive Skills Assessment of Digital Forensic Analysts](https://baylor-ir.tdl.org/handle/2104/11721) (2021), Baylor University
- Guillermo Campitelli and Fernand Gobet, [Herbert Simon's Decision-Making Approach: Investigation of Cognitive Processes in Experts](https://doi.org/10.1037/a0021256) (2010), which covers the Chase and Simon chess work
- Merim Bilalić, Peter McLeod and Fernand Gobet, [Inflexibility of experts: reality or myth?](https://pubmed.ncbi.nlm.nih.gov/17418112/) (2008), the chess puzzle study
- Derek Layder, [Investigative Research: Theory and Practice](https://doi.org/10.4135/9781526422392), introduction and glossary
