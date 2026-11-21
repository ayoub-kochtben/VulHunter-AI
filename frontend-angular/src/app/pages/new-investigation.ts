import { Component, inject, signal } from '@angular/core';
import { Router } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { Api, Skill, Target } from '../api.service';

@Component({
  selector: 'page-new',
  imports: [FormsModule],
  template: `
  <h1>New Investigation</h1>
  <p class="muted">Define an authorized target and scope, then manually select one skill.</p>

  <div class="grid two">
    <!-- Target / scope -->
    <div class="card">
      <h2>1 · Target & scope</h2>
      <label>Use existing target</label>
      <select [(ngModel)]="selectedTargetId" (ngModelChange)="onPickTarget()">
        <option value="">— create new —</option>
        @for (t of targets(); track t.id) { <option [value]="t.id">{{ t.name }} ({{ t.base_url }})</option> }
      </select>

      @if (!selectedTargetId) {
        <label>Name</label><input [(ngModel)]="form.name" placeholder="Local Juice Shop">
        <label>Target URL</label><input [(ngModel)]="form.base_url" placeholder="http://127.0.0.1:3000/">
        <label>Allowed hosts (comma separated; defaults to target host)</label>
        <input [(ngModel)]="form.allowed_hosts" placeholder="127.0.0.1:3000">
        <label>Environment</label>
        <select [(ngModel)]="form.environment">
          <option value="local">local</option>
          <option value="portswigger-lab">portswigger-lab</option>
          <option value="bug-bounty">bug-bounty</option>
        </select>
        <div class="row">
          <div style="flex:1"><label>Rate limit (req/s)</label><input type="number" [(ngModel)]="form.rate_limit_rps"></div>
          <div style="flex:1"><label>Max requests</label><input type="number" [(ngModel)]="form.max_requests"></div>
        </div>
        <label>Authorization note</label>
        <textarea [(ngModel)]="form.authorization_note" placeholder="I own / am authorized to test this target."></textarea>
        <label class="chk"><input type="checkbox" [(ngModel)]="form.active_testing_authorized"> I authorize active testing (sends probes)</label>
      } @else {
        <div class="scopebox">
          <div><span class="muted">URL</span> <code>{{ current()?.base_url }}</code></div>
          <div><span class="muted">Hosts</span> <code>{{ current()?.allowed_hosts?.join(', ') }}</code></div>
          <div><span class="muted">Active</span>
            <span class="badge" [class.ok]="current()?.active_testing_authorized" [class.off]="!current()?.active_testing_authorized">
              {{ current()?.active_testing_authorized ? 'authorized' : 'passive only' }}</span></div>
        </div>
      }
    </div>

    <!-- Skill + mode -->
    <div class="card">
      <h2>2 · Select a skill</h2>
      <div class="skills">
        @for (s of skills(); track s.name) {
          <div class="skill" [class.sel]="skill===s.name" (click)="skill=s.name">
            <div class="row"><span class="badge {{ s.name }}">{{ s.name.toUpperCase() }}</span>
              <b>{{ s.title }}</b><div class="spacer"></div>
              @if (skill===s.name) { <span class="pill">selected</span> }</div>
            <div class="muted small">{{ s.description }}</div>
          </div>
        }
      </div>

      <h2 style="margin-top:18px">3 · Mode & options</h2>
      <label class="chk"><input type="radio" name="mode" value="passive" [(ngModel)]="mode"> Passive (observe only)</label>
      <label class="chk"><input type="radio" name="mode" value="active" [(ngModel)]="mode"> Active (send probes — requires authorization)</label>

      @if (skill==='idor') {
        <label>IDOR owned resources (one URL per line; use #marker to assert a private string)</label>
        <textarea [(ngModel)]="idorResources" placeholder="http://127.0.0.1:3000/orders/1001#secret_alice"></textarea>
        <div class="muted small">Define test accounts on the target (owner + attacker) for cross-account checks.</div>
      }
      <label class="chk"><input type="checkbox" [(ngModel)]="useZap"> Use OWASP ZAP (if connected)</label>
      <label>Semgrep source path (optional)</label>
      <input [(ngModel)]="sourcePath" placeholder="C:\\path\\to\\app\\src">

      @if (error()) { <div class="err">{{ error() }}</div> }
      <button style="margin-top:14px; width:100%" [disabled]="busy()" (click)="launch()">
        {{ busy() ? 'Launching…' : '▶ Launch investigation' }}</button>
    </div>
  </div>
  `,
  styles: [`
    .two { grid-template-columns: 1fr 1fr; margin-top: 16px; }
    .chk { display: flex; align-items: center; gap: 8px; color: var(--text); margin: 10px 0 0; font-size: 13px; }
    .chk input { width: auto; }
    .skill { border: 1px solid var(--border); border-radius: 9px; padding: 11px; margin-bottom: 9px; cursor: pointer; }
    .skill:hover { border-color: var(--accent-2); }
    .skill.sel { border-color: var(--accent); background: #27e0b00d; }
    .small { font-size: 12px; margin-top: 4px; }
    .scopebox > div { padding: 7px 0; border-bottom: 1px solid var(--border); }
    .err { color: var(--red); margin-top: 10px; font-size: 13px; }
    @media (max-width:760px){ .two{grid-template-columns:1fr;} }
  `],
})
export class NewInvestigation {
  private api = inject(Api);
  private router = inject(Router);
  skills = signal<Skill[]>([]);
  targets = signal<Target[]>([]);
  selectedTargetId = '';
  skill = 'xss';
  mode = 'active';
  useZap = false;
  sourcePath = '';
  idorResources = '';
  busy = signal(false);
  error = signal('');
  form: any = { name: '', base_url: '', allowed_hosts: '', environment: 'local',
    rate_limit_rps: 2, max_requests: 150, authorization_note: '', active_testing_authorized: true };

  constructor() {
    this.api.skills().subscribe(s => this.skills.set(s));
    this.api.targets().subscribe(t => this.targets.set(t));
  }
  current() { return this.targets().find(t => t.id === this.selectedTargetId); }
  onPickTarget() { this.error.set(''); }

  private ensureTarget(): Promise<string> {
    if (this.selectedTargetId) return Promise.resolve(this.selectedTargetId);
    const hosts = this.form.allowed_hosts ? this.form.allowed_hosts.split(',').map((x: string) => x.trim()).filter(Boolean) : [];
    const body = { ...this.form, allowed_hosts: hosts };
    return new Promise((res, rej) => this.api.createTarget(body).subscribe({
      next: t => { this.targets.update(a => [t, ...a]); this.selectedTargetId = t.id; res(t.id); },
      error: e => rej(e),
    }));
  }
  async launch() {
    this.busy.set(true); this.error.set('');
    try {
      const tid = await this.ensureTarget();
      const options: any = { use_zap: this.useZap };
      if (this.sourcePath) options.source_path = this.sourcePath;
      if (this.skill === 'idor' && this.idorResources.trim()) {
        options.resources = this.idorResources.split('\n').map(l => l.trim()).filter(Boolean).map(l => {
          const [url, contains] = l.split('#'); return contains ? { url, contains } : { url };
        });
      }
      this.api.startInvestigation({ target_id: tid, skill: this.skill, mode: this.mode, options }).subscribe({
        next: (r: any) => this.router.navigate(['/investigations', r.id]),
        error: e => { this.error.set(this.msg(e)); this.busy.set(false); },
      });
    } catch (e) { this.error.set(this.msg(e)); this.busy.set(false); }
  }
  msg(e: any) { return e?.error?.detail ? (typeof e.error.detail === 'string' ? e.error.detail : JSON.stringify(e.error.detail)) : (e?.message || 'request failed'); }
}
