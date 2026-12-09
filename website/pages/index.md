---
template: home.html
title: Nimbus
description: Nimbus helps AWS teams turn Prowler findings and Terraform sources into reviewable patch proposals or migration guides.
---
<section class="crt" aria-labelledby="h-statement">
<div class="crt__bar"><span>Special statement</span><span>Nimbus bulletin · v[[VERSION]]</span></div>
<div class="crt__body hero">
<div>
<h1 id="h-statement" class="statement glow">Security findings, forecast into fixes.</h1>
<p class="lede">For AWS teams using Prowler and Terraform, Nimbus turns supported findings into a proposed patch or a migration guide. It refuses when it cannot identify a unique target or safely propose a change.</p>
<p class="actions"><a class="btn" href="demo/">Explore the sample</a> <a class="btn btn--ghost" href="docs/">Read the docs</a> <a class="btn btn--ghost" href="#demo">Watch the recording</a></p>
</div>
<img class="hero__mascot pixel" src="assets/img/nimbus-happy.svg" width="272" height="176" alt="Happy cloud mascot">
<figure class="sample-fig" style="grid-column: 1 / -1; margin: 0;">
<pre class="sample" aria-label="Recorded console output from a separate Nimbus run"><code>Nimbus fix: PROPOSED (PARTIALLY_REFUSED)
  findings 27 · eligible 24 · drop-in 18 · migration 0 · no change 0 · refused 6 · unsupported 0
  refused: NO_MATCHING_RESOURCE ×6
  tier safe: 12 fixes
  tier all: 18 fixes
<span class="dim"># reviewed Terraform plan for the patch:</span>
Plan: 1 to add, 5 to change, <span class="gold">0 to destroy</span>.</code></pre>
<figcaption class="small">Excerpt from a separate historical run. The plan line describes the reviewed plan for that patch, not a guarantee about your plan. Nimbus itself ran no plan and applied nothing.</figcaption>
</figure>
</div>
</section>
<section class="crt" aria-labelledby="h-conditions">
<div class="crt__bar"><span>Current conditions</span><span>Offline · no credentials</span></div>
<div class="crt__body">
<h2 id="h-conditions" class="sr-only">Current conditions</h2>
<ul class="readouts">
<li class="readout"><span class="readout__value">[[RULES]]</span><span class="readout__label">rules</span></li>
<li class="readout"><span class="readout__value">[[CHECKS]]</span><span class="readout__label">Prowler checks</span></li>
<li class="readout"><span class="readout__value">Create / update</span><span class="readout__label">expected drop-in actions</span></li>
</ul>
</div>
</section>
<section class="crt" aria-labelledby="h-forecast">
<div class="crt__bar"><span>The forecast</span><span>Five steps</span></div>
<div class="crt__body">
<h2 id="h-forecast" class="statement" style="font-size: clamp(1.6rem, 3.5vw, 2.4rem);">From finding to reviewable patch.</h2>
<ul class="tiles">
<li class="tile"><h3>READ</h3><p>Prowler findings in OCSF, CSV or ASFF form, checked and size-limited.</p></li>
<li class="tile"><h3>MATCH</h3><p>Each finding to exactly one Terraform resource, by name, state id or singleton. No fuzzy matching.</p></li>
<li class="tile"><h3>PATCH</h3><p>Edit operations from [[RULES]] rules, each attribute checked against an allowlist cited from the AWS provider source.</p></li>
<li class="tile"><h3>PROVE</h3><p>The patched files are parsed again: the original plus exactly the intended change, nothing else.</p></li>
<li class="tile"><h3>DELIVER</h3><p>A proposed patch or migration guide, with review notes and next steps. Cumulative tier patches are included when two or more tiers have distinct, nonempty diffs.</p></li>
</ul>
<p><a href="how-it-works/">How it works</a></p>
</div>
</section>
<section class="crt" aria-labelledby="h-advisories">
<div class="crt__bar"><span>Advisories</span><span>In effect at all times</span></div>
<div class="crt__body">
<h2 id="h-advisories" class="sr-only">Advisories</h2>
<p class="advisory">Nimbus never applies anything. Nimbus never calls AWS or needs credentials. Nimbus never runs terraform plan or apply. Nimbus never edits your Terraform files. Nimbus never guesses which resource a finding means.</p>
<p><a href="safety/">Safety: what is enforced, and where</a></p>
</div>
</section>
<section class="crt" aria-labelledby="h-local">
<div class="crt__bar"><span>Local observations</span><span>Three surfaces, one report</span></div>
<div class="crt__body">
<h2 id="h-local" class="sr-only">Local observations</h2>
<div class="shots">
<figure><img src="assets/img/surface-cli.png" width="1920" height="1080" loading="lazy" alt="The nimbus fix command in a terminal, with its summary of proposed fixes."><figcaption><strong>CLI.</strong> <code>nimbus fix</code> writes the patch, the pull request text and the next steps.</figcaption></figure>
<figure><img src="docs/screenshots/report-dark.png" width="1365" height="768" loading="lazy" alt="The Nimbus report.html in the dark theme, showing the findings table."><figcaption><strong>report.html.</strong> <code>nimbus fix --html</code> writes one static file. It opens from disk and needs no server or network.</figcaption></figure>
<figure><img src="assets/img/surface-tui.png" width="1920" height="1080" loading="lazy" alt="The Nimbus terminal UI showing the results tab."><figcaption><strong>Terminal UI.</strong> <code>nimbus-tui</code> renders the same report. It applies nothing.</figcaption></figure>
</div>
</div>
</section>
<section class="crt crt--plain" id="demo" aria-labelledby="h-demo">
<div class="crt__bar"><span>Recorded on a real account</span><span>us-east-1</span></div>
<div class="demo">
<div class="demo__copy">
<h2 id="h-demo" class="sr-only">Recorded on a real account</h2>
<p>The recorded demonstration starts with 48 failing findings in demo scope. Nimbus proposed fixes for 29 findings, and the reviewed plan had 8 creates, 8 updates and 0 destroys. The changes were deployed, and Nimbus compared the rescan: 29 matching finding IDs passed. The video was recorded from the demo account; waiting time was omitted.</p>
</div>
<video controls preload="metadata" poster="demo/media/nimbus-demo-poster.jpg" width="1920" height="1080">
<source src="demo/media/nimbus-demo.mp4" type="video/mp4">
<track kind="captions" src="demo/media/nimbus-demo.vtt" srclang="en" label="English">
A silent video with on-screen subtitles. The transcript below gives the same text.
</video>
<details class="transcript-box">
<summary>Transcript</summary>
<!-- transcript -->
</details>
</div>
</section>
<section class="crt" aria-labelledby="h-extended">
<div class="crt__bar"><span>Install</span><span>Release line</span></div>
<div class="crt__body">
<h2 id="h-extended" class="sr-only">Install</h2>
<ul class="forecast">
<li><strong>Public software release</strong> Available on PyPI as <code>nimbus-iac</code>. The sample and documentation are available now.</li>
<li><strong>Evaluating Nimbus?</strong> <a href="demo/">Inspect a synthetic proposal</a> without installing anything.</li>
<li><strong>Already have Nimbus?</strong> Follow the <a href="docs/first-proposal/">first proposal guide</a>.</li>
</ul>
<p><a href="install/">Install Nimbus</a></p>
</div>
</section>
