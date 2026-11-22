import { Component, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { DatePipe } from '@angular/common';
import { Api, Investigation } from '../api.service';

@Component({
  selector: 'page-dashboard',
  imports: [RouterLink, DatePipe],
  template: `
  <h1>Dashboard</h1>
  <p class="muted">Overview of investigations, findings and model status.</p>

  <div class="grid kpis">
    <div class="card"><div class="muted">Targets</div><div class="kpi">{{ status()?.targets ?? '—' }}</div></div>
    <div class="card"><div class="muted">Investigations</div><div class="kpi">{{ totalInvs() }}</div></div>
    <div class="card"><div class="muted">Confirmed findings</div><div class="kpi" style="color:var(--red)">{{ confirmed() }}</div></div>
    <div class="card"><div class="muted">Potential findings</div><div class="kpi" style="color:var(--orange)">{{ potential() }}</div></div>
  </div>

  <div class="grid two">
    <div class="card">
      <h2>Model & engine status</h2>
      <div class="statlist">
        <div><span class="dot" [class.on]="status()?.llm?.available" [class.offdot]="!status()?.llm?.available"></span>
          Local LLM <span class="pill">{{ status()?.llm?.model }}</span>
          <span class="badge" [class.ok]="status()?.llm?.available" [class.off]="!status()?.llm?.available">{{ status()?.llm?.available ? 'online':'offline' }}</span></div>
        <div><span class="dot" [class.on]="status()?.ml?.available" [class.offdot]="!status()?.ml?.available"></span>
          ML classifier <span class="badge" [class.ok]="status()?.ml?.available" [class.off]="!status()?.ml?.available">{{ status()?.ml?.available ? 'ready':'n/a' }}</span>
          @if (status()?.ml?.accuracy != null) { <span class="muted">acc {{ status()?.ml?.accuracy }}</span> }</div>
        <div><span class="dot on"></span>RAG embeddings <span class="pill">{{ status()?.embeddings?.model }}</span></div>
        <div><span class="dot" [class.on]="status()?.zap?.available" [class.offdot]="!status()?.zap?.available"></span>
          OWASP ZAP <span class="badge" [class.ok]="status()?.zap?.available" [class.off]="!status()?.zap?.available">{{ status()?.zap?.available ? 'connected':'optional/off' }}</span></div>
        <div><span class="dot" [class.on]="status()?.semgrep?.available" [class.offdot]="!status()?.semgrep?.available"></span>
          Semgrep <span class="badge" [class.ok]="status()?.semgrep?.available" [class.off]="!status()?.semgrep?.available">{{ status()?.semgrep?.available ? 'installed':'optional/off' }}</span></div>
        <div><span class="dot" [class.on]="status()?.browser_verifier?.available" [class.offdot]="!status()?.browser_verifier?.available"></span>
          Browser verifier <span class="pill">playwright</span>
          <span class="badge" [class.ok]="status()?.browser_verifier?.available" [class.off]="!status()?.browser_verifier?.available">{{ status()?.browser_verifier?.available ? 'ready (DOM-XSS)':'optional/off' }}</span></div>
      </div>
    </div>

    <div class="card">
      <h2>Vulnerability distribution</h2>
      @if (dist().length) {
        @for (d of dist(); track d.label) {
          <div class="distrow">
            <span class="badge {{ d.cat }}">{{ d.cat.toUpperCase() }}</span>
            <span class="badge {{ d.status }}">{{ d.status }}</span>
            <div class="bar"><span [style.width.%]="d.pct"></span></div>
            <b>{{ d.n }}</b>
          </div>
        }
      } @else { <div class="empty">No findings yet.</div> }
    </div>
  </div>

  <div class="card">
    <div class="row"><h2>Recent investigations</h2><div class="spacer"></div>
      <a routerLink="/new"><button class="sm">+ New</button></a></div>
    @if (invs().length) {
      <table>
        <thead><tr><th>Skill</th><th>Mode</th><th>Status</th><th>Findings</th><th>Started</th><th></th></tr></thead>
        <tbody>
          @for (i of invs(); track i.id) {
            <tr>
              <td><span class="badge {{ i.skill }}">{{ i.skill.toUpperCase() }}</span></td>
              <td>{{ i.mode }}</td>
              <td><span class="badge" [class.ok]="i.status==='completed'" [class.off]="i.status!=='completed'">{{ i.status }}</span></td>
              <td>{{ i.summary?.confirmed ?? 0 }}C / {{ i.summary?.potential ?? 0 }}P</td>
              <td class="muted">{{ i.created_at | date:'short' }}</td>
              <td><a [routerLink]="['/investigations', i.id]">view →</a></td>
            </tr>
          }
        </tbody>
      </table>
    } @else { <div class="empty">No investigations yet. Create one to begin.</div> }
  </div>
  `,
  styles: [`
    .kpis { grid-template-columns: repeat(4,1fr); margin: 16px 0; }
    .two { grid-template-columns: 1fr 1fr; margin-bottom: 16px; }
    .statlist > div { padding: 9px 0; border-bottom: 1px solid var(--border); display: flex; align-items: center; gap: 8px; }
    .statlist > div:last-child { border: none; }
    .distrow { display: grid; grid-template-columns: 60px 92px 1fr 30px; align-items: center; gap: 10px; padding: 7px 0; }
    @media (max-width: 760px){ .kpis{grid-template-columns:1fr 1fr;} .two{grid-template-columns:1fr;} }
  `],
})
export class Dashboard {
  private api = inject(Api);
  status = signal<any>(null);
  invs = signal<Investigation[]>([]);
  constructor() {
    this.api.status().subscribe(s => this.status.set(s));
    this.api.investigations().subscribe(x => this.invs.set(x));
  }
  totalInvs() { return this.invs().length; }
  confirmed() { return this.invs().reduce((a, i) => a + (i.summary?.confirmed || 0), 0); }
  potential() { return this.invs().reduce((a, i) => a + (i.summary?.potential || 0), 0); }
  dist() {
    const fd = this.status()?.findings_distribution || [];
    const max = Math.max(1, ...fd.map((r: any) => r.n));
    return fd.map((r: any) => ({ label: r.category + r.status, cat: r.category, status: r.status, n: r.n, pct: (r.n / max) * 100 }));
  }
}
