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
      <div class="muted small auth">Authorization: {{ r.target?.authorization_note || '—' }}</div>
    </div>

    @for (f of r.findings; track f.id) {
      <div class="card finding">
        <div class="row"><span class="badge {{ f.status }}">{{ f.status }}</span>
          <span class="badge {{ f.severity }}">{{ f.severity }}</span>
          <b>{{ f.title }}</b><div class="spacer"></div><span class="pill">conf {{ f.confidence }}</span></div>
        <div class="muted small mono">{{ f.endpoint }} @if (f.parameter) { · param={{ f.parameter }} }</div>
        <div class="grid two">
          <div>
            <b class="lbl">Technical evidence</b>
            @for (e of f.evidence; track $index) {
              <div class="ev"><span class="badge {{ sev(e.strength) }}">{{ e.strength }}</span> <b>{{ e.kind }}</b> — {{ e.detail }}
                @if (e.evidence_ids?.length) { <span class="pill xs">ids: {{ e.evidence_ids.length }}</span> }</div>
            }
          </div>
          <div>
            <b class="lbl">Risk</b><p class="small">{{ f.risk }}</p>
            <b class="lbl">Remediation</b><p class="small">{{ f.remediation }}</p>
            <b class="lbl">Sources</b><div class="row">@for (s of f.sources; track s) { <span class="pill">{{ s }}</span> }</div>
            @if (f.related_reports?.length) {
              <b class="lbl">Related public reports</b>
              @for (rr of f.related_reports; track $index) { <div class="small"><a [href]="rr.url" target="_blank">{{ rr.title }}</a> <span class="muted">({{ rr.similarity }})</span></div> }
            }
          </div>
        </div>
      </div>
    } @empty { <div class="card empty">No findings — target appears clean for this skill, or investigation did not complete.</div> }

    <div class="card">
      <div class="muted small">{{ r.disclaimer }}</div>
    </div>
  }
  `,
  styles: [`
    .head { align-items: center; gap: 12px; margin-bottom: 14px; }
    .meta { grid-template-columns: repeat(6,1fr); }
    .meta .muted { font-size: 11px; text-transform: uppercase; letter-spacing: .5px; }
    .auth { margin-top: 12px; border-top: 1px solid var(--border); padding-top: 10px; }
    .finding { margin-bottom: 14px; }
    .two { grid-template-columns: 1fr 1fr; margin-top: 10px; }
    .lbl { font-size: 11px; text-transform: uppercase; letter-spacing: .5px; color: var(--muted); display: block; margin: 8px 0 3px; }
    .ev { border-left: 2px solid var(--border); padding: 4px 0 4px 9px; margin: 6px 0; font-size: 12px; }
    .small { font-size: 12px; } .xs { font-size: 10px; }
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
