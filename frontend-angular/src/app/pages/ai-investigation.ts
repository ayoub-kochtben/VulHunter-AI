import { Component, OnDestroy, inject, signal } from '@angular/core';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { DatePipe } from '@angular/common';
import { Api, Finding, Investigation } from '../api.service';

@Component({
  selector: 'page-ai',
  imports: [RouterLink, DatePipe],
  template: `
  @if (!id()) {
    <h1>AI Investigations</h1>
    <p class="muted">Select an investigation to watch the agent's evidence-based reasoning.</p>
    <div class="card">
      @if (list().length) {
        <table>
          <thead><tr><th>Skill</th><th>Mode</th><th>Status</th><th>Findings</th><th>Started</th><th></th></tr></thead>
          <tbody>@for (i of list(); track i.id) {
            <tr>
              <td><span class="badge {{ i.skill }}">{{ i.skill.toUpperCase() }}</span></td>
              <td>{{ i.mode }}</td><td>{{ i.status }}</td>
              <td>{{ i.summary?.confirmed ?? 0 }}C / {{ i.summary?.potential ?? 0 }}P</td>
              <td class="muted">{{ i.created_at | date:'short' }}</td>
              <td><a [routerLink]="['/investigations', i.id]">open →</a></td>
            </tr>
          }</tbody>
        </table>
      } @else { <div class="empty">No investigations yet.</div> }
    </div>
  } @else if (inv(); as v) {
    <div class="row head">
      <a routerLink="/investigations" class="muted">← all</a>
      <h1 style="margin:0">{{ v.skill.toUpperCase() }} investigation</h1>
      <span class="badge {{ v.skill }}">{{ v.mode }}</span>
      <span class="badge" [class.ok]="v.status==='completed'" [class.off]="v.status!=='completed'">{{ v.status }}</span>
      <div class="spacer"></div>
      @if (v.running) { <button class="danger sm" (click)="stop()">■ Stop</button> }
      <a [routerLink]="['/reports', v.id]"><button class="ghost sm">Report →</button></a>
    </div>

    <div class="card">
      <div class="row"><b>Progress</b><div class="spacer"></div><span class="pill">{{ v.progress }}%</span>
        <span class="pill">{{ v.requests_used ?? 0 }} requests</span></div>
      <div class="bar" style="margin-top:8px"><span [style.width.%]="v.progress"></span></div>
      @if (v.error) { <div class="err">{{ v.error }}</div> }
    </div>

    <div class="grid two">
      <div class="card">
        <h2>Agent reasoning log</h2>
        <div class="scroll log">
          @for (s of v.steps; track $index) {
            <div [class]="s.level"><span class="muted">{{ s.ts | date:'HH:mm:ss' }}</span> {{ s.message }}</div>
          }
        </div>
      </div>
      <div class="card">
        <h2>LLM assessment</h2>
        @if (v.llm_analysis && v.llm_analysis.assessment !== 'unavailable') {
          <div class="row"><span class="badge {{ v.llm_analysis.assessment }}">{{ v.llm_analysis.assessment }}</span>
            <span class="pill">conf {{ v.llm_analysis.confidence }}</span></div>
          <p>{{ v.llm_analysis.reasoning }}</p>
          @if (v.llm_analysis.caveats) { <div class="muted small">⚠ {{ v.llm_analysis.caveats }}</div> }
          @if (v.llm_analysis.recommended_manual_checks?.length) {
            <div class="muted small">Manual checks:</div>
            <ul class="small">@for (c of v.llm_analysis.recommended_manual_checks; track c) { <li>{{ c }}</li> }</ul>
          }
        } @else { <div class="muted">LLM interpretation not available (model offline or no positive observations).</div> }

        <h2 style="margin-top:16px">ML predictions ({{ v.ml_predictions?.length || 0 }})</h2>
        <div class="scroll">
          @for (m of v.ml_predictions || []; track $index) {
            <div class="mlrow"><span class="badge {{ m.prediction.label }}">{{ m.prediction.label }}</span>
              <span class="pill">{{ m.prediction.confidence }}</span>
              <span class="muted small clip">{{ m.text }}</span></div>
          } @empty { <div class="muted">No ML hints.</div> }
        </div>
      </div>
    </div>

    <div class="grid two">
      <div class="card">
        <h2>Findings ({{ findings().length }})</h2>
        @for (f of findings(); track f.id) {
          <div class="finding">
            <div class="row"><span class="badge {{ f.status }}">{{ f.status }}</span>
              <b>{{ f.title }}</b><div class="spacer"></div><span class="pill">conf {{ f.confidence }}</span></div>
            <div class="muted small mono">{{ f.endpoint }} @if (f.parameter) { · param={{ f.parameter }} }</div>
            <div class="row src">@for (s of f.sources; track s) { <span class="pill">{{ s }}</span> }</div>
            @for (e of f.evidence.slice(0,3); track $index) {
              <div class="ev"><span class="badge {{ sevClass(e.strength) }}">{{ e.strength }}</span> {{ e.detail }}</div>
            }
          </div>
        } @empty { <div class="muted">No findings emitted (clean, or still running).</div> }
      </div>
      <div class="card">
        <h2>Retrieved public reports (RAG)</h2>
        <div class="muted small">Context only — similarity is not proof of vulnerability.</div>
        @for (r of v.rag_results || []; track $index) {
          <div class="rag">
            <div class="row"><b class="clip">{{ r.title }}</b><div class="spacer"></div><span class="pill">{{ r.similarity }}</span></div>
            <div class="muted small">{{ r.source }} @if (r.is_synthetic) { <span class="badge off">synthetic</span> }</div>
            <a [href]="r.url" target="_blank" class="small">{{ r.url }}</a>
          </div>
        } @empty { <div class="muted">No related reports retrieved.</div> }

        <h2 style="margin-top:14px">Scanner observations</h2>
        <div class="muted small">ZAP: {{ (v.scanner_results?.zap?.alerts?.length) || 0 }} alert(s) ·
          Semgrep: {{ (v.scanner_results?.semgrep?.length) || 0 }} finding(s)</div>
      </div>
    </div>
  }
  `,
  styles: [`
    .head { align-items: center; gap: 12px; margin-bottom: 14px; }
    .two { grid-template-columns: 1fr 1fr; margin-top: 16px; }
    .err { color: var(--red); margin-top: 8px; }
    .small { font-size: 12px; } .clip { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 320px; }
    .mlrow { display: flex; align-items: center; gap: 8px; padding: 5px 0; border-bottom: 1px solid var(--border); }
    .finding { border: 1px solid var(--border); border-radius: 9px; padding: 11px; margin-bottom: 10px; }
    .src { gap: 5px; margin: 7px 0; }
    .ev { font-size: 12px; color: var(--muted); margin: 5px 0; padding-left: 4px; border-left: 2px solid var(--border); padding: 3px 0 3px 8px; }
    .rag { border-bottom: 1px solid var(--border); padding: 8px 0; }
    @media (max-width:760px){ .two{grid-template-columns:1fr;} }
  `],
})
export class AiInvestigation implements OnDestroy {
  private api = inject(Api);
  private route = inject(ActivatedRoute);
  private router = inject(Router);
  id = signal<string | null>(null);
  inv = signal<Investigation | null>(null);
  findings = signal<Finding[]>([]);
  list = signal<Investigation[]>([]);
  private timer: any;

  constructor() {
    this.route.paramMap.subscribe(p => {
      const id = p.get('id');
      this.id.set(id);
      clearInterval(this.timer);
      if (id) { this.poll(id); this.timer = setInterval(() => this.poll(id), 1500); }
      else { this.api.investigations().subscribe(x => this.list.set(x)); }
    });
  }
  poll(id: string) {
    this.api.investigation(id).subscribe(v => {
      this.inv.set(v);
      if (!v.running && ['completed', 'stopped', 'error'].includes(v.status)) clearInterval(this.timer);
    });
    this.api.findings(id).subscribe(f => this.findings.set(f));
  }
  stop() { const id = this.id(); if (id) this.api.stopInvestigation(id).subscribe(); }
  sevClass(s: string) { return s === 'strong' ? 'high' : s === 'medium' ? 'medium' : 'low'; }
  ngOnDestroy() { clearInterval(this.timer); }
}
