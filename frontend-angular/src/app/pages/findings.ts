import { Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { Api, Finding } from '../api.service';

@Component({
  selector: 'page-findings',
  imports: [FormsModule, RouterLink],
  template: `
  <h1>Findings</h1>
  <p class="muted">All findings across investigations. Only strong, reproducible evidence yields "confirmed".</p>
  <div class="card">
    <div class="row filt">
      <select [(ngModel)]="status" (ngModelChange)="load()"><option value="">any status</option>
        <option value="confirmed">confirmed</option><option value="potential">potential</option>
        <option value="false_positive">false positive</option></select>
      <select [(ngModel)]="category" (ngModelChange)="load()"><option value="">any category</option>
        <option value="xss">xss</option><option value="sqli">sqli</option><option value="idor">idor</option></select>
      <div class="spacer"></div><span class="muted">{{ findings().length }} finding(s)</span>
    </div>
    @if (findings().length) {
      <table>
        <thead><tr><th>Status</th><th>Category</th><th>Title</th><th>Endpoint</th><th>Param</th><th>Conf.</th><th>Sources</th><th></th></tr></thead>
        <tbody>@for (f of findings(); track f.id) {
          <tr (click)="sel.set(sel()===f.id ? null : f.id)" class="clk">
            <td><span class="badge {{ f.status }}">{{ f.status }}</span></td>
            <td><span class="badge {{ f.category }}">{{ f.category.toUpperCase() }}</span></td>
            <td>{{ f.title }}</td>
            <td class="mono clip">{{ f.endpoint }}</td>
            <td>{{ f.parameter || '—' }}</td>
            <td>{{ f.confidence }}</td>
            <td>@for (s of f.sources; track s) { <span class="pill xs">{{ s }}</span> }</td>
            <td><a [routerLink]="['/investigations', f.investigation_id]" (click)="$event.stopPropagation()">inv →</a></td>
          </tr>
          @if (sel()===f.id) {
            <tr><td colspan="8" class="detail">
              <div class="grid two">
                <div>
                  <b>Evidence</b>
                  @for (e of f.evidence; track $index) {
                    <div class="ev"><span class="badge {{ sev(e.strength) }}">{{ e.strength }}</span>
                      <b>{{ e.kind }}</b> — {{ e.detail }}
                      @if (e.false_positive_checks?.length) {
                        <div class="muted xs">FP checks: {{ e.false_positive_checks.join('; ') }}</div> }
                    </div>
                  }
                </div>
                <div>
                  <b>Risk</b><p class="small">{{ f.risk }}</p>
                  <b>Remediation</b><p class="small">{{ f.remediation }}</p>
                  @if (f.ml_prediction) { <b>ML hint</b><div><span class="badge {{ f.ml_prediction.label }}">{{ f.ml_prediction.label }}</span> {{ f.ml_prediction.confidence }}</div> }
                  @if (f.related_reports?.length) {
                    <b>Related reports</b>
                    @for (r of f.related_reports; track $index) { <div class="small"><a [href]="r.url" target="_blank">{{ r.title }}</a> ({{ r.similarity }})</div> }
                  }
                </div>
              </div>
            </td></tr>
          }
        }</tbody>
      </table>
    } @else { <div class="empty">No findings match.</div> }
  </div>
  `,
  styles: [`
    .filt { align-items: center; margin-bottom: 10px; }
    .filt select { max-width: 180px; }
    .clk { cursor: pointer; }
    .clip { max-width: 260px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .pill.xs, .xs { font-size: 10px; } .pill.xs { margin-right: 3px; }
    .detail { background: #0c1320; }
    .two { grid-template-columns: 1fr 1fr; }
    .ev { border-left: 2px solid var(--border); padding: 4px 0 4px 9px; margin: 6px 0; font-size: 12px; }
    .small { font-size: 12px; }
    @media (max-width:760px){ .two{grid-template-columns:1fr;} }
  `],
})
export class FindingsPage {
  private api = inject(Api);
  findings = signal<Finding[]>([]);
  sel = signal<string | null>(null);
  status = ''; category = '';
  constructor() { this.load(); }
  load() { this.api.allFindings({ status: this.status || undefined, category: this.category || undefined }).subscribe(f => this.findings.set(f)); }
  sev(s: string) { return s === 'strong' ? 'high' : s === 'medium' ? 'medium' : 'low'; }
}
