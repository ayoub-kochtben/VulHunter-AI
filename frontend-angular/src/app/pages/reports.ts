import { Component, inject, signal } from '@angular/core';
import { ActivatedRoute, RouterLink } from '@angular/router';
import { DatePipe } from '@angular/common';
import { Api, Investigation } from '../api.service';

@Component({
  selector: 'page-reports',
  imports: [RouterLink, DatePipe],
  template: `
  @if (!id()) {
    <h1>Reports</h1>
    <p class="muted">Select an investigation to view its detailed, evidence-based report.</p>
    <div class="card">
      @if (list().length) {
        <table>
          <thead><tr><th>Skill</th><th>Status</th><th>Confirmed</th><th>Potential</th><th>Date</th><th></th></tr></thead>
          <tbody>@for (i of list(); track i.id) {
            <tr><td><span class="badge {{ i.skill }}">{{ i.skill.toUpperCase() }}</span></td>
              <td>{{ i.status }}</td><td>{{ i.summary?.confirmed ?? 0 }}</td><td>{{ i.summary?.potential ?? 0 }}</td>
              <td class="muted">{{ i.created_at | date:'short' }}</td>
              <td><a [routerLink]="['/reports', i.id]">open →</a></td></tr>
          }</tbody>
        </table>
      } @else { <div class="empty">No investigations yet.</div> }
    </div>
  } @else if (rep(); as r) {
    <div class="row head">
      <a routerLink="/reports" class="muted">← all</a>
      <h1 style="margin:0">Investigation Report</h1><div class="spacer"></div>
      <a [href]="pdfUrl()" target="_blank"><button class="ghost sm">⤓ PDF</button></a>
      <button class="ghost sm" (click)="copyJson()">⧉ JSON</button>
    </div>

    <div class="card">
      <div class="grid meta">
        <div><span class="muted">Skill</span><div><span class="badge {{ r.investigation.skill }}">{{ r.investigation.skill.toUpperCase() }}</span></div></div>
        <div><span class="muted">Target</span><div class="mono small">{{ r.target?.base_url }}</div></div>
        <div><span class="muted">Mode</span><div>{{ r.investigation.mode }}</div></div>
        <div><span class="muted">Status</span><div>{{ r.investigation.status }}</div></div>
        <div><span class="muted">Requests</span><div>{{ r.investigation.requests_used }}</div></div>
        <div><span class="muted">Confirmed / Potential</span><div>{{ r.summary?.confirmed ?? 0 }} / {{ r.summary?.potential ?? 0 }}</div></div>
      </div>
    </div>

    <div class="grid two">
      <div class="card">
        <h2>Agent reasoning log</h2>
        <div class="scroll log">
          @for (s of r.steps || []; track $index) {
            <div [class]="s.level"><span class="muted">{{ s.ts | date:'HH:mm:ss' }}</span> {{ s.message }}</div>
          } @empty { <div class="muted">No log.</div> }
        </div>
      </div>
      <div class="card">
        <h2>LLM assessment</h2>
        @if (r.llm_analysis && r.llm_analysis.assessment !== 'unavailable') {
          <div class="row"><span class="badge {{ r.llm_analysis.assessment }}">{{ r.llm_analysis.assessment }}</span>
            <span class="pill">conf {{ r.llm_analysis.confidence }}</span></div>
          <p>{{ r.llm_analysis.reasoning }}</p>
          @if (r.llm_analysis.caveats) { <div class="muted small">⚠ {{ r.llm_analysis.caveats }}</div> }
          @if (r.llm_analysis.recommended_manual_checks?.length) {
            <div class="muted small">Manual checks:</div>
            <ul class="small">@for (c of r.llm_analysis.recommended_manual_checks; track c) { <li>{{ c }}</li> }</ul>
          }
        } @else { <div class="muted">LLM interpretation not available (model offline or no positive observations).</div> }
      </div>
    </div>

    <div class="grid two">
      <div class="card">
        <h2>Findings ({{ r.findings.length }})</h2>
        @for (f of r.findings; track f.id) {
          <div class="finding">
            <div class="row"><span class="badge {{ f.status }}">{{ f.status }}</span>
              <b>{{ f.title }}</b><div class="spacer"></div><span class="pill">conf {{ f.confidence }}</span></div>
            <div class="muted small mono">{{ f.endpoint }} @if (f.parameter) { · param={{ f.parameter }} }</div>
            <div class="row src">@for (s of f.sources; track s) { <span class="pill">{{ s }}</span> }</div>
            @for (e of f.evidence; track $index) {
              <div class="ev"><span class="badge {{ sev(e.strength) }}">{{ e.strength }}</span> {{ e.detail }}</div>
            }
          </div>
        } @empty { <div class="muted">No findings — target appears clean for this skill, or investigation did not complete.</div> }
      </div>
      <div class="card">
        <h2>Retrieved public reports (RAG)</h2>
        <div class="muted small">Context only — similarity is not proof of vulnerability.</div>
        @for (rr of r.rag_reports || []; track $index) {
          <div class="rag">
            <div class="row"><b class="clip">{{ rr.title }}</b><div class="spacer"></div><span class="pill">{{ rr.similarity }}</span></div>
            <div class="muted small">{{ rr.source }} @if (rr.is_synthetic) { <span class="badge off">synthetic</span> }</div>
            <a [href]="rr.url" target="_blank" class="small">{{ rr.url }}</a>
          </div>
        } @empty { <div class="muted">No related reports retrieved.</div> }

        <h2 style="margin-top:14px">Scanner observations</h2>
        <div class="muted small">ZAP: {{ (r.scanner_results?.zap?.alerts?.length) || 0 }} alert(s) ·
          Semgrep: {{ (r.scanner_results?.semgrep?.length) || 0 }} finding(s)</div>
      </div>
    </div>

    <div class="card">
      <div class="muted small">{{ r.disclaimer }}</div>
    </div>
  }
  `,
  styles: [`
    .head { align-items: center; gap: 12px; margin-bottom: 14px; }
    .meta { grid-template-columns: repeat(6,1fr); }
    .meta .muted { font-size: 11px; text-transform: uppercase; letter-spacing: .5px; }
    .two { grid-template-columns: 1fr 1fr; margin-top: 16px; }
    .scroll { max-height: 320px; overflow: auto; }
    .log > div { font-size: 12px; padding: 2px 0; font-family: ui-monospace, monospace; }
    .finding { border: 1px solid var(--border); border-radius: 9px; padding: 11px; margin-bottom: 10px; }
    .src { gap: 5px; margin: 7px 0; }
    .ev { font-size: 12px; color: var(--muted); margin: 5px 0; border-left: 2px solid var(--border); padding: 3px 0 3px 8px; }
    .rag { border-bottom: 1px solid var(--border); padding: 8px 0; }
    .clip { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 320px; }
    .small { font-size: 12px; }
    @media (max-width:760px){ .meta{grid-template-columns:1fr 1fr;} .two{grid-template-columns:1fr;} }
  `],
})
export class ReportsPage {
  private api = inject(Api);
  private route = inject(ActivatedRoute);
  id = signal<string | null>(null);
  rep = signal<any>(null);
  list = signal<Investigation[]>([]);
  constructor() {
    this.route.paramMap.subscribe(p => {
      const id = p.get('id'); this.id.set(id);
      if (id) this.api.report(id).subscribe(r => this.rep.set(r));
      else this.api.investigations().subscribe(x => this.list.set(x));
    });
  }
  pdfUrl() { return this.api.reportPdfUrl(this.id()!); }
  sev(s: string) { return s === 'strong' ? 'high' : s === 'medium' ? 'medium' : 'low'; }
  copyJson() { navigator.clipboard?.writeText(JSON.stringify(this.rep(), null, 2)); }
}
