# SentinelArc — 2-Minute Presentation Script

Total time budget: ~2:40 (was 2:00; the new architecture slide adds ~0:40)
- PART 0 — Slide 0 "How the system fits together" (architecture): ~0:40
- PART 1 — Live demo (simulator): 1:00
- PART 2 — Slide 1 "Proof on Real Hardware" (4 screenshots): ~0:24
- PART 3 — Slide 2 "The Challenge of the Experimentation": ~0:36

If you are hard-locked to 2:00, the easiest cuts: drop the demo's honeypot/
scrub detail, and trim Slide 2's last sentence. Spoken pace assumed
~145 words/min. Narration below is timed to fit.

---

## PART 0 — SLIDE 0: "HOW THE SYSTEM FITS TOGETHER" (~0:40)

Goal: show the architecture diagram from our manual, in plain language, then
connect it to Prof. Cronin's incident-reporting research, then hand off to the
live demo. Audience is non-technical, so lead with one analogy and stick to it.

The one analogy: "Think of a network as an office building, and our system as an
automated security team for it." Annotate the manual's diagram with these
plain-language labels:

| Component (on the diagram) | Plain-language label / analogy |
| --- | --- |
| Detection Server | The guard + CCTV in the lobby — watches everyone coming in and recognizes troublemakers by behavior |
| Firewall block | The guard locks the door on that one person |
| ScrubGate | A bouncer at the gate — only well-behaved visitors get through; floods are stopped before they reach the offices |
| Honeypot + tarpit | A decoy room that lures the intruder and keeps them busy, away from the real offices |
| C2 server + nodes | Security HQ coordinating guards across branch offices; if one branch is hit, HQ can alert all |
| IncidentReporter | The official logbook — every confirmed attack is filed as a permanent incident report |

Slide bullets (concise, for the slide itself):
- Our system is an automated security team for a network.
- It SEES and DECIDES (Detection Server: the guard/CCTV), ACTS (locks the door /
  filters at the gate / traps in a decoy), and COORDINATES across machines (C2).
- It RECORDS every confirmed attack into IncidentReporter — a working prototype
  of the incident-reporting system Prof. Cronin's team researches. They study how
  incidents should be reported; we built the piece that actually does it, fed by
  real detections.
- The live demo runs this entire pipeline, end to end.

Narration:

> "Quick picture first. Think of a network as an office building, and our system
> as its automated security team. One part is the guard watching the lobby — it
> spots an attacker by their behavior and locks the door on them. A second part is
> a bouncer at the gate that only lets clean traffic through, plus a decoy room
> that traps the intruder. A command center coordinates these guards across many
> machines.
>
> And every confirmed attack is filed as an incident report. That reporter is a
> prototype I built for Prof. Cronin's research team: they study how security
> incidents should be reported, but had no system — so ours produces the real
> incident data their research needs.
>
> The live demo you're about to see runs this whole pipeline, end to end, in about
> fifteen seconds."

(~120 words. If tight, cut the bouncer/decoy sentence — the guard + reporter are
the must-keep ideas.)

---

## PART 1 — LIVE DEMO (1:00)

Action: open the simulator, press **Auto Demo**, then narrate while it plays and
point at each window. (Auto Demo runs ~15s; keep talking through and after it.)

> "This is our full system, simulated end to end. I'll run the whole
> attack-to-response cycle once. [press Auto Demo]
>
> On the left, the **attacker** launches a six-vector denial-of-service flood.
> In the center, the **client** node detects it instantly and, with no operator
> action, blocks the source at the Windows firewall, scrubs the flood at the
> gate, and traps the attacker in a honeypot.
>
> On the right, the **server** records the incident and asks the operator to
> authorize a response. We authorize, and the node floods the attacker back.
>
> Now watch the attacker's **Task Manager**: its network saturates and the
> machine stops responding. One key point: even after we block, our
> captured-packet count and link usage stay high, because we sit downstream of
> the link itself.
>
> Everything you just saw runs on the exact same dashboard and sequence as our
> real system — which I'll prove next, on real hardware."

(~150 words.)

Honesty line to keep handy if asked: the simulator splits the system into three
windows for clarity; in a real single-host deployment the same dashboard performs
both the client (detection) and server (C2) roles.

---

## PART 2 — SLIDE 1: "PROOF ON REAL HARDWARE" (~0:24)

Layout: four screenshots, one quad. Suggested captions under each image:

1. `Launcher.png`
   Caption: "Launcher: all services live — Detection :5000, C2 :9999,
   Reporter :5001, ScrubGate :8080, Diversion :9994."

2. `Auto block.jpg`
   Caption: "Real Windows Firewall rules, one per attacker IP
   (`netsh ... CyberReporting_Block_192.168.50.2`) — not a mock-up."

3. `counter-attack.jpg`
   Caption: "Real authorization moment: UDP_FLOOD from 192.168.50.2 detected,
   firewall block already active."

4. `Attack_edit.png`
   Caption: "Attacker's own Task Manager: 968 Mbps sent out, 7.1 Mbps received
   back from our counter-attack."

Narration:

> "We ran this for real, on two laptops over a direct cable. The launcher shows
> every service live. This command proves the firewall rules are genuine, one per
> attacker IP. Here is the real authorization moment. And on the attacker's own
> machine: 968 megabits out, and 7.1 coming back from our counter-attack — from a
> single defender PC. At company scale, every client tied to one server fires
> together, so that 7.1 climbs far higher."

(~70 words. The scaling point — single host gives 7.1 Mbps; a coordinated fleet
multiplies it — is the takeaway of this slide.)

---

## PART 3 — SLIDE 2: "THE CHALLENGE OF THE EXPERIMENTATION" (~0:36)

Slide bullets (concise, for the slide itself):

System limits
- Defense and counter-attack run on a single host, after the NIC: they protect
  the machine's CPU / sockets / state, but cannot return saturated inbound link
  bandwidth — that needs upstream filtering (switch / router / ISP / cloud).
- Counter-attack strength is bound by one host; real impact needs many
  coordinated nodes.

Test limits
- Validated only on two isolated laptops over a direct link — never at
  production / internet scale.

Legal limit of hack-back
- Retaliating against a computer ("hack-back") is illegal in most jurisdictions,
  e.g. the U.S. Computer Fraud and Abuse Act — even against an attacker.
- A lawful counter-attack would require certainty that the source IP is the
  true attacker.

Why that is unsolved (the future challenge)
- DDoS deliberately hides its origin: spoofed source IPs and botnets of innocent,
  compromised machines. The source IP is usually not the real attacker.
- Reliable attribution from network traffic alone is not achievable with today's
  technology.
- Therefore safe, lawful counter-attack depends on solving attribution — our
  future challenge.

Narration:

> "Two honest limits. First, the technical one: our system runs on a single host,
> after the network card, so it protects the machine but cannot give back
> saturated link bandwidth — and we could only test on two isolated laptops, not
> at real scale.
>
> Second, the legal one: hack-back itself is illegal in most jurisdictions, even
> against an attacker. A lawful counter-attack would require us to be certain the
> source IP is the real attacker — but attacks deliberately spoof their source and
> hide behind botnets of innocent machines. Attribution that strong is not
> possible with today's technology. So a safe, lawful counter-attack is our future
> challenge."

(~100 words; trim the last sentence or the "not at real scale" clause if you run
long.)

---

## QUICK CUE CARD (read-at-a-glance during the talk)

| Time | Slide / screen | Say in one line |
| --- | --- | --- |
| 0:00 | Slide 0 (architecture) | "Network = a building; our system = its automated security team." |
| 0:15 | Slide 0 | "Guard spots and locks out the attacker; bouncer + decoy stop the flood." |
| 0:30 | Slide 0 | "Every attack is filed as an incident report — the prototype I built for Prof. Cronin's team." |
| 0:40 | Simulator | "Full system, end to end — running it once." (press Auto Demo) |
| 0:50 | Attacker / Client | "Six-vector DoS; client auto-blocks, scrubs, honeypots — no operator action." |
| 1:10 | Server | "Server logs it and asks to authorize; we authorize; node floods back." |
| 1:20 | Task Manager | "Attacker saturates and hangs. We sit downstream, so link usage stays high." |
| 1:35 | — | "Same dashboard and sequence as the real system. Proof next." |
| 1:40 | Slide 1 (4 shots) | "Real, on two laptops: services live, real firewall rules, real authorization, 968 out / 7.1 back." |
| 2:04 | Slide 1 | "7.1 is one PC; a company fleet firing together multiplies it." |
| 2:04 | Slide 2 | "Limit 1: single host after the NIC, can't return link bandwidth, tested only at small scale." |
| 2:25 | Slide 2 | "Limit 2: hack-back is illegal; needs certainty of the true attacker IP." |
| 2:35 | Slide 2 | "Spoofing + botnets make attribution near-impossible today — our future challenge." |

Mercy University STEM Ready SRI 2026 — Authorized research use only.
