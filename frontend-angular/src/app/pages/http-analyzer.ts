import { Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { JsonPipe } from '@angular/common';
import { Api, Target } from '../api.service';

@Component({
  selector: 'page-http',
  imports: [FormsModule, JsonPipe],
  template: `
  <h1>HTTP Analyzer</h1>
  <p class="muted">Send a single scope-checked request and inspect the raw exchange. Probes that send
    test input require active authorization on the target.</p>

  <div class="card req">
    <div class="row">
      <select [(ngModel)]="targetId" style="max-width:280px">
        <option value="">select target…</option>
        @for (t of targets(); track t.id) { <option [value]="t.id">{{ t.name }}</option> }
      </select>
      <select [(ngModel)]="method" style="max-width:110px">
        <option>GET</option><option>HEAD</option><option>OPTIONS</option><option>POST</option>
      </select>
      <input [(ngModel)]="url" placeholder="http://127.0.0.1:3000/search?q=test" style="flex:1">
      <button [disabled]="busy() || !targetId || !url" (click)="send()">{{ busy() ? '…' : 'Send' }}</button>
    </div>
    <label class="chk"><input type="checkbox" [(ngModel)]="active"> mark as active probe (sends test input)</label>
    @if (error()) { <div class="err">{{ error() }}</div> }
  </div>

  @if (res(); as r) {
    <div class="grid two">
      <div class="card">
        <h2>Response</h2>
        <div class="row metr">
          <span class="badge" [class.ok]="r.status<400" [class.off]="r.status>=400">{{ r.status }}</span>
          <span class="pill">{{ r.elapsed_ms }} ms</span>
          <span class="pill">{{ r.body_length }} bytes</span>
          <span class="pill">{{ r.content_type }}</span>
        </div>
        @if (r.redirects?.length) { <div class="muted small">Redirects: {{ r.redirects.length }}</div> }
        <h2 style="margin-top:14px">Body (first 2 KB)</h2>
        <pre class="code">{{ r.body }}</pre>
      </div>
      <div class="card">
        <h2>Security header analysis</h2>
        <table>
          <tr><td>Missing headers</td><td>
            @if (r.header_observations?.missing_security_headers?.length) {
              @for (h of r.header_observations.missing_security_headers; track h) { <span class="badge medium">{{ h }}</span> }
            } @else { <span class="badge ok">none</span> }
          </td></tr>
          <tr><td>Server</td><td class="mono">{{ r.header_observations?.server || '—' }}</td></tr>
          <tr><td>X-Powered-By</td><td class="mono">{{ r.header_observations?.x_powered_by || '—' }}</td></tr>
          <tr><td>CSP</td><td class="mono">{{ r.header_observations?.csp || '—' }}</td></tr>
        </table>
        @if (r.query_params?.length) {
          <h2 style="margin-top:14px">Query parameters</h2>
          <div class="row">@for (p of r.query_params; track p) { <span class="pill">{{ p }}</span> }</div>
        }
        @if (r.forms?.length) {
          <h2 style="margin-top:14px">Forms ({{ r.forms.length }})</h2>
          @for (f of r.forms; track $index) {
            <div class="formbox"><span class="pill">{{ f.method }}</span> <code>{{ f.action }}</code>
              <div class="row">@for (i of f.inputs; track i.name) { <span class="pill">{{ i.name }}:{{ i.type }}</span> }</div>
            </div>
          }
        }
        <h2 style="margin-top:14px">Response headers</h2>
        <pre class="code">{{ r.response_headers | json }}</pre>
      </div>
    </div>
  }
  `,
  styles: [`
    .req .row { align-items: center; }
    .chk { display: flex; align-items: center; gap: 8px; margin-top: 10px; font-size: 13px; }
    .chk input { width: auto; }
    .two { grid-template-columns: 1fr 1fr; margin-top: 16px; }
    .metr { align-items: center; }
    .small { font-size: 12px; }
    .err { color: var(--red); margin-top: 8px; }
    .formbox { border: 1px solid var(--border); border-radius: 8px; padding: 9px; margin: 6px 0; }
    @media (max-width:760px){ .two{grid-template-columns:1fr;} }
  `],
})
export class HttpAnalyzer {
  private api = inject(Api);
  targets = signal<Target[]>([]);
  targetId = ''; method = 'GET'; url = ''; active = false;
  res = signal<any>(null); busy = signal(false); error = signal('');
  constructor() { this.api.targets().subscribe(t => { this.targets.set(t); if (t[0]) { this.targetId = t[0].id; this.url = t[0].base_url; } }); }
  send() {
    this.busy.set(true); this.error.set('');
    this.api.probe({ target_id: this.targetId, method: this.method, url: this.url, active: this.active }).subscribe({
      next: r => { this.res.set(r); this.busy.set(false); },
      error: e => { this.error.set(e?.error?.detail || e?.message || 'failed'); this.busy.set(false); },
    });
  }
}
