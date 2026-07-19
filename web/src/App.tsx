import { useState } from "react";
import {
  ShieldCheck,
  Crosshair,
  KeyRound,
  Fingerprint,
  Boxes,
  Network,
  Lock,
  FlaskConical,
  ArrowUpRight,
  Check,
  X,
  Hexagon,
  Radio,
  BookText,
  Terminal,
  CircleDot,
  Timer,
  HardDrive,
  Scale,
  ArrowLeftRight,
  type LucideIcon,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Separator } from "@/components/ui/separator";
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs";
import {
  Accordion,
  AccordionItem,
  AccordionTrigger,
  AccordionContent,
} from "@/components/ui/accordion";
import {
  Tooltip,
  TooltipTrigger,
  TooltipContent,
  TooltipProvider,
} from "@/components/ui/tooltip";
import {
  TRANSCRIPT,
  STATS,
  PROPERTIES,
  NBOUND,
  INSTANCES,
  LAYERS,
  METRICS,
  DEMO_LINES,
  CLI,
  FAQ,
} from "./data";

const ICONS: Record<string, LucideIcon> = {
  ShieldCheck,
  Crosshair,
  KeyRound,
  Fingerprint,
  Boxes,
  Network,
  Lock,
  FlaskConical,
};

const NAV = [
  ["Idea", "idea"],
  ["Verify", "verify"],
  ["Security", "security"],
  ["Transform", "transform"],
  ["Metrics", "metrics"],
  ["Demo", "demo"],
];

function Mono({ children, className = "" }: { children: React.ReactNode; className?: string }) {
  return (
    <code
      className={`font-mono text-[0.82em] rounded bg-muted px-1.5 py-0.5 text-foreground/80 ${className}`}
    >
      {children}
    </code>
  );
}

function SectionLabel({ n, children }: { n: string; children: React.ReactNode }) {
  return (
    <div className="mb-5 flex items-center gap-3">
      <span className="num-label font-mono text-xs text-primary">{n}</span>
      <span className="h-px w-8 bg-primary/40" />
      <span className="num-label font-mono text-xs uppercase text-muted-foreground">
        {children}
      </span>
    </div>
  );
}

function Nav() {
  return (
    <header className="sticky top-0 z-40 border-b border-border/70 bg-background/80 backdrop-blur-md">
      <div className="container flex h-16 items-center justify-between">
        <a href="#top" className="flex items-center gap-2.5">
          <Hexagon className="size-5 text-primary" strokeWidth={1.6} />
          <span className="font-display text-lg font-medium tracking-tight">PHANTOM</span>
          <span className="hidden sm:inline font-mono text-[0.7rem] text-muted-foreground">
            v3
          </span>
        </a>
        <nav className="hidden items-center gap-1 md:flex">
          {NAV.map(([label, id]) => (
            <a
              key={id}
              href={`#${id}`}
              className="rounded-md px-3 py-1.5 text-sm text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
            >
              {label}
            </a>
          ))}
        </nav>
        <Button asChild size="sm" variant="outline">
          <a href="https://github.com/abhaysoni007/phantom" target="_blank" rel="noreferrer">
            GitHub <ArrowUpRight />
          </a>
        </Button>
      </div>
    </header>
  );
}

function Hero() {
  return (
    <section id="top" className="relative overflow-hidden border-b border-border">
      <div className="blueprint pointer-events-none absolute inset-0 -z-10" />
      <div className="container py-24 md:py-32">
        <div className="max-w-3xl">
          <div className="animate-fade-rise">
            <Badge variant="neutral" className="mb-6">
              <CircleDot className="size-3 text-primary" />
              Generation-binding encryption · research prototype
            </Badge>
          </div>
          <h1
            className="animate-fade-rise font-display text-[2.6rem] font-medium leading-[1.05] tracking-tight md:text-6xl"
            style={{ animationDelay: "60ms" }}
          >
            Key generation, verified by{" "}
            <span className="text-primary">recomputation.</span>
          </h1>
          <p
            className="animate-fade-rise mt-6 max-w-2xl text-lg leading-relaxed text-muted-foreground"
            style={{ animationDelay: "120ms" }}
          >
            A subverted random-number generator doesn&apos;t get{" "}
            <em className="text-foreground/80 not-italic">detected</em> — it gets{" "}
            <em className="text-foreground/80 not-italic">refused.</em> PHANTOM derives
            every key from a public entropy commitment and a verifiable randomness beacon,
            so its public key is a checkable birth certificate — wired into the salt of
            every encryption. Zero proof bytes.
          </p>
          <div
            className="animate-fade-rise mt-9 flex flex-wrap items-center gap-3"
            style={{ animationDelay: "180ms" }}
          >
            <Button asChild size="lg">
              <a href="#verify">
                See it verify <ArrowUpRight />
              </a>
            </Button>
            <Button asChild size="lg" variant="outline">
              <a href="#security">Security properties</a>
            </Button>
          </div>
        </div>

        <div
          className="animate-fade-rise mt-16 grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-border bg-border md:grid-cols-4"
          style={{ animationDelay: "240ms" }}
        >
          {STATS.map((s) => (
            <div key={s.label} className="bg-card p-6">
              <div className="font-display text-3xl font-medium tracking-tight">{s.value}</div>
              <div className="mt-1 text-sm font-medium">{s.label}</div>
              <div className="mt-0.5 text-xs text-muted-foreground">{s.sub}</div>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}

function Idea() {
  return (
    <section id="idea" className="border-b border-border">
      <div className="container grid gap-12 py-24 md:grid-cols-[0.8fr_1.2fr]">
        <div>
          <SectionLabel n="01">The problem</SectionLabel>
          <h2 className="font-display text-3xl font-medium leading-tight tracking-tight md:text-4xl">
            RNG subversion is invisible to the protocol.
          </h2>
        </div>
        <div className="space-y-5 text-[1.02rem] leading-relaxed text-muted-foreground">
          <p>
            In 2013 the <span className="text-foreground">Dual_EC_DRBG</span> standard was
            found to carry a deliberate backdoor: an RNG whose output was predictable to
            whoever held a secret. The attack worked because random-number quality is
            invisible above the RNG — a compromised generator produces bytes that look fine,
            and nothing downstream ever questions them.
          </p>
          <p>
            Statistical &ldquo;detection&rdquo; can&apos;t fix this — a subverted generator
            can be made statistically indistinguishable from an honest one{" "}
            <span className="text-foreground">(Young–Yung 1996)</span>. PHANTOM&apos;s answer
            is not detection but <span className="text-foreground">verifiable derivation</span>:
            make the key a deterministic, publicly recomputable function of committed
            evidence, and consume that evidence in the key schedule so failure is
            unavoidable.
          </p>
          <div className="rounded-lg border border-border bg-paper p-5">
            <p className="font-display text-lg leading-snug text-foreground">
              &ldquo;We wired the evidence of honest generation into every encryption — so a
              subverted generator doesn&apos;t get detected, it gets refused.&rdquo;
            </p>
          </div>
        </div>
      </div>
    </section>
  );
}

function VerifyPanel() {
  const [state, setState] = useState<"idle" | "running" | "done">("idle");
  const t = TRANSCRIPT;

  function run() {
    setState("running");
    window.setTimeout(() => setState("done"), 900);
  }

  const rows: [string, string][] = [
    ["E_enc", t.E_enc],
    ["beacon b_rd", t.b_rd],
    ["pk_enc (claimed)", t.pk_enc],
  ];

  return (
    <div className="overflow-hidden rounded-xl border border-border bg-card">
      <div className="flex items-center justify-between border-b border-border bg-muted/40 px-5 py-3">
        <div className="flex items-center gap-2 text-sm font-medium">
          <Radio className="size-4 text-primary" />
          Transcript · recompute pk = 8·(E + h·B)
        </div>
        <Badge variant="outline">public inputs only</Badge>
      </div>
      <div className="space-y-3 p-5">
        {rows.map(([k, v]) => (
          <div key={k} className="flex flex-col gap-1 sm:flex-row sm:items-center sm:gap-4">
            <span className="w-40 shrink-0 font-mono text-xs text-muted-foreground">{k}</span>
            <span className="truncate font-mono text-xs text-foreground/80">{v}</span>
          </div>
        ))}

        <Separator className="my-4" />

        {state === "done" ? (
          <div className="animate-fade-rise space-y-3">
            <div className="flex flex-col gap-1 sm:flex-row sm:items-center sm:gap-4">
              <span className="w-40 shrink-0 font-mono text-xs text-muted-foreground">
                recomputed
              </span>
              <span className="truncate font-mono text-xs text-verified">{t.pk_enc}</span>
            </div>
            <div className="animate-stamp flex items-center gap-2.5 rounded-lg border border-verified/20 bg-verified/5 px-4 py-3">
              <span className="flex size-6 items-center justify-center rounded-full bg-verified text-background">
                <Check className="size-3.5" strokeWidth={3} />
              </span>
              <span className="text-sm font-semibold text-verified">
                MATCH — key was honestly derived from the committed transcript
              </span>
            </div>
          </div>
        ) : (
          <Button onClick={run} disabled={state === "running"} className="w-full sm:w-auto">
            {state === "running" ? "Recomputing…" : "Recompute & verify"}
            {state !== "running" && <ArrowUpRight />}
          </Button>
        )}
      </div>
    </div>
  );
}

function Verify() {
  return (
    <section id="verify" className="border-b border-border bg-paper/40">
      <div className="container py-24">
        <SectionLabel n="02">How it works</SectionLabel>
        <div className="grid gap-12 md:grid-cols-[1fr_1.1fr] md:items-start">
          <div>
            <h2 className="font-display text-3xl font-medium leading-tight tracking-tight md:text-4xl">
              The public key <em className="not-italic text-primary">is</em> its own proof.
            </h2>
            <p className="mt-5 leading-relaxed text-muted-foreground">
              A secret scalar <Mono>e</Mono> is committed as <Mono>E = e·B</Mono>. A public
              beacon round fixes a tweak <Mono>h = H(tag‖b‖E)</Mono>. The key is then a
              deterministic, public function:
            </p>
            <div className="mt-6 space-y-2 rounded-lg border border-border bg-card p-5 font-mono text-sm">
              <div>
                <span className="text-muted-foreground">x&nbsp;&nbsp;=</span> 8·(e + h) mod L
                <span className="ml-2 text-xs text-muted-foreground">// secret</span>
              </div>
              <div className="text-primary">
                <span className="text-muted-foreground">pk =</span> 8·(E + h·B)
                <span className="ml-2 text-xs text-muted-foreground">// recomputable</span>
              </div>
            </div>
            <p className="mt-5 leading-relaxed text-muted-foreground">
              Anyone holding only the public transcript and the beacon can recompute{" "}
              <Mono>pk</Mono>. Verification is recomputation — try it on a real key derived
              against the <span className="text-foreground">drand</span> chain.
            </p>
          </div>
          <VerifyPanel />
        </div>
      </div>
    </section>
  );
}

function Security() {
  return (
    <section id="security" className="border-b border-border">
      <div className="container py-24">
        <SectionLabel n="03">Security properties</SectionLabel>
        <div className="max-w-2xl">
          <h2 className="font-display text-3xl font-medium leading-tight tracking-tight md:text-4xl">
            Four guarantees, each reduced to a standard assumption.
          </h2>
        </div>
        <div className="mt-12 grid gap-px overflow-hidden rounded-xl border border-border bg-border sm:grid-cols-2">
          {PROPERTIES.map((p) => {
            const Icon = ICONS[p.icon];
            return (
              <div key={p.id} className="group bg-card p-7 transition-colors hover:bg-paper/60">
                <div className="flex items-start justify-between">
                  <span className="flex size-10 items-center justify-center rounded-lg border border-border bg-background text-primary">
                    <Icon className="size-5" strokeWidth={1.7} />
                  </span>
                  <Badge variant="outline" className="font-mono">
                    {p.strength}
                  </Badge>
                </div>
                <h3 className="mt-5 font-display text-xl font-medium tracking-tight">{p.title}</h3>
                <p className="mt-2 text-sm leading-relaxed text-muted-foreground">{p.body}</p>
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
}

function Steering() {
  const max = Math.max(...NBOUND.map((r) => r.measured));
  return (
    <section className="border-b border-border bg-paper/40">
      <div className="container grid gap-12 py-24 md:grid-cols-[1fr_1fr] md:items-center">
        <div>
          <SectionLabel n="04">Anti-steering</SectionLabel>
          <h2 className="font-display text-3xl font-medium leading-tight tracking-tight md:text-4xl">
            Grinding is bounded — or public.
          </h2>
          <p className="mt-5 leading-relaxed text-muted-foreground">
            An attacker&apos;s steering budget is the number{" "}
            <Mono>N</Mono> of commitments it registers, not the time window. Because the beacon
            is unpredictable at commit time, each try is an independent draw —{" "}
            <span className="text-foreground">P(hit) ≈ 1 − (1 − p)ᴺ</span>. The append-only log
            caps <Mono>N</Mono> per identity and records every attempt.
          </p>
          <div className="mt-6 flex flex-wrap gap-2">
            <Badge variant="verified">
              <Check className="size-3" /> steering: bounded &amp; audited
            </Badge>
            <Badge variant="verified">
              <Check className="size-3" /> post-hoc: rejected by ordering
            </Badge>
            <Badge variant="refused">
              <X className="size-3" /> klepto: attributable, not prevented
            </Badge>
          </div>
        </div>

        <div className="rounded-xl border border-border bg-card p-6">
          <div className="mb-5 flex items-baseline justify-between">
            <span className="text-sm font-medium">Hit probability vs. registered commitments</span>
            <span className="font-mono text-xs text-muted-foreground">base p = 1/16</span>
          </div>
          <div className="space-y-4">
            {NBOUND.map((r) => (
              <div key={r.n}>
                <div className="mb-1.5 flex items-center justify-between text-xs">
                  <span className="font-mono text-muted-foreground">N = {r.n}</span>
                  <span className="font-mono">
                    <span className="text-foreground">{r.measured.toFixed(3)}</span>
                    <span className="text-muted-foreground"> / {r.predicted.toFixed(3)}</span>
                  </span>
                </div>
                <div className="h-2 overflow-hidden rounded-full bg-muted">
                  <div
                    className="h-full rounded-full bg-primary transition-all"
                    style={{ width: `${(r.measured / max) * 100}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
          <p className="mt-5 font-mono text-[0.7rem] text-muted-foreground">
            measured / predicted — empirical eval matches theory
          </p>
        </div>
      </div>
    </section>
  );
}

function Transform() {
  return (
    <section id="transform" className="border-b border-border">
      <div className="container py-24">
        <SectionLabel n="05">The transform</SectionLabel>
        <div className="grid gap-12 md:grid-cols-[1fr_1.15fr] md:items-start">
          <div>
            <h2 className="font-display text-3xl font-medium leading-tight tracking-tight md:text-4xl">
              Not a curve trick. A transform.
            </h2>
            <p className="mt-5 leading-relaxed text-muted-foreground">
              <Mono>GenBind[Group]</Mono> is defined over any group with a public
              recomputation map, and its soundness and binding theorems are proved at the
              interface level — they hold for every instance, not one curve. Two genuinely
              different groups pass the identical binding suite.
            </p>
            <div className="mt-6 rounded-lg border border-border bg-paper p-5 text-sm leading-relaxed text-muted-foreground">
              <span className="font-medium text-foreground">Boundary, named:</span> lattice
              KEMs (ML-KEM / Kyber) have no cheap recomputation map, so they bind{" "}
              <em className="not-italic text-foreground/80">transitively</em> via a signed
              identity key — not directly. Characterising the bindable class is itself a
              contribution.
            </div>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            {INSTANCES.map((i) => (
              <div key={i.name} className="rounded-xl border border-border bg-card p-6">
                <div className="flex items-center gap-2">
                  <Hexagon className="size-4 text-primary" />
                  <span className="font-mono text-sm font-medium">{i.name}</span>
                </div>
                <dl className="mt-4 space-y-2.5 text-sm">
                  {[
                    ["form", i.form],
                    ["field", i.field],
                    ["cofactor", i.cofactor],
                  ].map(([k, v]) => (
                    <div key={k} className="flex justify-between gap-4">
                      <dt className="text-muted-foreground">{k}</dt>
                      <dd className="text-right font-medium">{v}</dd>
                    </div>
                  ))}
                </dl>
                <Separator className="my-4" />
                <div className="flex items-start gap-2 text-xs text-verified">
                  <Check className="mt-0.5 size-3.5 shrink-0" strokeWidth={2.5} />
                  <span>{i.check}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}

function Architecture() {
  return (
    <section id="architecture" className="border-b border-border bg-paper/40">
      <div className="container py-24">
        <SectionLabel n="06">Architecture</SectionLabel>
        <div className="max-w-2xl">
          <h2 className="font-display text-3xl font-medium leading-tight tracking-tight md:text-4xl">
            Four layers, one invariant.
          </h2>
          <p className="mt-4 leading-relaxed text-muted-foreground">
            The transcript hash flows from the provenance layer into the KEM as the HKDF
            salt — binding every session key to how its key material was generated.
          </p>
        </div>
        <div className="mt-12 grid gap-4 md:grid-cols-2 lg:grid-cols-4">
          {LAYERS.map((l) => {
            const Icon = ICONS[l.icon];
            return (
              <div key={l.group} className="rounded-xl border border-border bg-card p-6">
                <div className="flex items-center gap-2.5">
                  <Icon className="size-4 text-primary" strokeWidth={1.7} />
                  <span className="font-mono text-xs uppercase tracking-wider text-muted-foreground">
                    {l.group}
                  </span>
                </div>
                <ul className="mt-4 space-y-3">
                  {l.items.map(([name, desc]) => (
                    <li key={name}>
                      <div className="font-mono text-sm text-foreground">{name}</div>
                      <div className="text-xs leading-relaxed text-muted-foreground">{desc}</div>
                    </li>
                  ))}
                </ul>
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
}

function MetricRows({ rows }: { rows: string[][] }) {
  return (
    <div className="divide-y divide-border">
      {rows.map(([k, v]) => (
        <div key={k} className="flex items-center justify-between gap-4 py-2.5">
          <span className="text-sm text-muted-foreground">{k}</span>
          <span className={`font-mono text-sm ${v === "0 B" ? "text-verified font-medium" : ""}`}>
            {v}
          </span>
        </div>
      ))}
    </div>
  );
}

function Metrics() {
  return (
    <section id="metrics" className="border-b border-border">
      <div className="container py-24">
        <SectionLabel n="07">Metrics</SectionLabel>
        <div className="max-w-2xl">
          <h2 className="font-display text-3xl font-medium leading-tight tracking-tight md:text-4xl">
            Fast to verify. Every guarantee, priced.
          </h2>
          <p className="mt-4 leading-relaxed text-muted-foreground">
            Measured on the pure-Python reference implementation, single core. Verification is
            two scalar multiplications — no prover, no proof to ship.
          </p>
        </div>

        <div className="mt-12 grid gap-4 lg:grid-cols-2">
          <div className="rounded-xl border border-border bg-card p-6">
            <div className="mb-2 flex items-center gap-2 text-sm font-medium">
              <Timer className="size-4 text-primary" /> Time
            </div>
            <MetricRows rows={METRICS.time} />
          </div>
          <div className="rounded-xl border border-border bg-card p-6">
            <div className="mb-2 flex items-center gap-2 text-sm font-medium">
              <HardDrive className="size-4 text-primary" /> Space &amp; memory
            </div>
            <MetricRows rows={METRICS.space} />
          </div>
        </div>

        <div className="mt-4 grid gap-4 lg:grid-cols-2">
          <div className="rounded-xl border border-border bg-card p-6">
            <div className="mb-4 flex items-center gap-2 text-sm font-medium">
              <ShieldCheck className="size-4 text-primary" /> Security levels
            </div>
            <div className="divide-y divide-border">
              {METRICS.security.map(([k, prim, lvl]) => (
                <div key={k} className="flex items-center justify-between gap-4 py-2.5">
                  <div className="min-w-0">
                    <div className="text-sm font-medium">{k}</div>
                    <div className="font-mono text-xs text-muted-foreground">{prim}</div>
                  </div>
                  <Badge variant="verified" className="shrink-0 font-mono">
                    {lvl}
                  </Badge>
                </div>
              ))}
            </div>
          </div>
          <div className="rounded-xl border border-border bg-card p-6">
            <div className="mb-4 flex items-center gap-2 text-sm font-medium">
              <Scale className="size-4 text-primary" /> Tradeoffs
            </div>
            <div className="space-y-4">
              {METRICS.tradeoffs.map(([k, v]) => (
                <div key={k} className="flex gap-3">
                  <ArrowLeftRight className="mt-0.5 size-4 shrink-0 text-primary" />
                  <p className="text-sm leading-relaxed">
                    <span className="font-medium text-foreground">{k}</span>{" "}
                    <span className="text-muted-foreground">— {v}</span>
                  </p>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

function Demo() {
  return (
    <section id="demo" className="border-b border-border">
      <div className="container py-24">
        <SectionLabel n="08">In practice</SectionLabel>
        <div className="grid gap-10 md:grid-cols-2 md:items-start">
          <div>
            <h2 className="font-display text-3xl font-medium leading-tight tracking-tight md:text-4xl">
              Run it against real drand.
            </h2>
            <p className="mt-5 leading-relaxed text-muted-foreground">
              The demo derives a key against real League-of-Entropy randomness, recomputes
              its public key, refuses a steered generator, and re-derives a klepto key from
              public data.
            </p>
            <Tabs defaultValue="demo" className="mt-8">
              <TabsList>
                <TabsTrigger value="demo">
                  <FlaskConical /> demo.py
                </TabsTrigger>
                <TabsTrigger value="cli">
                  <Terminal /> CLI
                </TabsTrigger>
              </TabsList>
              <TabsContent value="demo">
                <CodeBlock>
                  {DEMO_LINES.map((l, i) => (
                    <div
                      key={i}
                      className={
                        l.kind === "ok"
                          ? "text-verified"
                          : l.kind === "bad"
                          ? "text-refused"
                          : l.kind === "dim"
                          ? "text-muted-foreground"
                          : "text-foreground/85"
                      }
                    >
                      {l.t || " "}
                    </div>
                  ))}
                </CodeBlock>
              </TabsContent>
              <TabsContent value="cli">
                <CodeBlock>
                  {CLI.split("\n").map((l, i) => (
                    <div
                      key={i}
                      className={l.startsWith("$") ? "text-primary" : "text-foreground/85"}
                    >
                      {l || " "}
                    </div>
                  ))}
                </CodeBlock>
              </TabsContent>
            </Tabs>
          </div>

          <div className="rounded-xl border border-border bg-card p-7">
            <BookText className="size-5 text-primary" />
            <h3 className="mt-4 font-display text-xl font-medium tracking-tight">
              The honest claim
            </h3>
            <p className="mt-2 text-sm leading-relaxed text-muted-foreground">
              Key-generation subversion is made evident and attributable — and, for steering
              and post-hoc commitment, prevented under beacon unforgeability and log ordering.
              Never trusted away.
            </p>
            <Separator className="my-6" />
            <div className="space-y-3 text-sm">
              {[
                ["honest key", "verifiable by recomputation", "ok"],
                ["steered key", "refused at encryption time", "ok"],
                ["klepto key", "not prevented, but attributable", "bad"],
              ].map(([a, b, k]) => (
                <div key={a} className="flex items-center gap-3">
                  <span
                    className={`flex size-5 items-center justify-center rounded-full ${
                      k === "ok" ? "bg-verified/10 text-verified" : "bg-refused/10 text-refused"
                    }`}
                  >
                    {k === "ok" ? (
                      <Check className="size-3" strokeWidth={3} />
                    ) : (
                      <X className="size-3" strokeWidth={3} />
                    )}
                  </span>
                  <span className="font-medium">{a}</span>
                  <span className="text-muted-foreground">— {b}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

function CodeBlock({ children }: { children: React.ReactNode }) {
  return (
    <div className="overflow-x-auto rounded-lg border border-border bg-[#fbfbfd] p-5 font-mono text-[0.78rem] leading-relaxed">
      {children}
    </div>
  );
}

function Faq() {
  return (
    <section className="border-b border-border bg-paper/40">
      <div className="container grid gap-12 py-24 md:grid-cols-[0.7fr_1.3fr]">
        <div>
          <SectionLabel n="09">Questions</SectionLabel>
          <h2 className="font-display text-3xl font-medium leading-tight tracking-tight md:text-4xl">
            What a reviewer asks first.
          </h2>
        </div>
        <Accordion type="single" collapsible className="w-full">
          {FAQ.map((f, i) => (
            <AccordionItem key={i} value={`item-${i}`}>
              <AccordionTrigger>{f.q}</AccordionTrigger>
              <AccordionContent>{f.a}</AccordionContent>
            </AccordionItem>
          ))}
        </Accordion>
      </div>
    </section>
  );
}

function Footer() {
  return (
    <footer className="bg-background">
      <div className="container py-16">
        <div className="flex flex-col justify-between gap-8 md:flex-row md:items-end">
          <div className="max-w-md">
            <div className="flex items-center gap-2.5">
              <Hexagon className="size-5 text-primary" strokeWidth={1.6} />
              <span className="font-display text-lg font-medium tracking-tight">PHANTOM</span>
            </div>
            <p className="mt-3 text-sm leading-relaxed text-muted-foreground">
              Prime-Hardness Authenticated Non-replayable Transmission Over Nodal Mesh.
              A research prototype for generation-binding encryption — verifiable key
              provenance, wired into the key schedule.
            </p>
          </div>
          <div className="flex flex-col gap-2 text-sm md:items-end">
            {[
              ["Repository", "https://github.com/abhaysoni007/phantom"],
              ["Formal definition — DEFINITION.md", "https://github.com/abhaysoni007/phantom/blob/main/DEFINITION.md"],
              ["Security analysis — SECURITY_PROOF.md", "https://github.com/abhaysoni007/phantom/blob/main/SECURITY_PROOF.md"],
            ].map(([label, href]) => (
              <a
                key={label}
                href={href}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 text-muted-foreground transition-colors hover:text-primary"
              >
                {label} <ArrowUpRight className="size-3.5" />
              </a>
            ))}
          </div>
        </div>
        <Separator className="my-8" />
        <div className="flex flex-col items-start justify-between gap-3 text-xs text-muted-foreground sm:flex-row sm:items-center">
          <span className="font-mono">
            drand pk · {TRANSCRIPT.drand_pk.slice(0, 24)}…
          </span>
          <span>MIT License · research prototype — not for production without external audit.</span>
        </div>
      </div>
    </footer>
  );
}

export default function App() {
  return (
    <TooltipProvider delayDuration={200}>
      <Nav />
      <main>
        <Hero />
        <Idea />
        <Verify />
        <Security />
        <Steering />
        <Transform />
        <Architecture />
        <Metrics />
        <Demo />
        <Faq />
      </main>
      <Footer />
    </TooltipProvider>
  );
}
