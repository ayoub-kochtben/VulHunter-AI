import { Component, inject, signal } from '@angular/core';
import { Api, Skill } from '../api.service';

@Component({
  selector: 'page-skills',
  template: `
  <h1>Skills</h1>
  <p class="muted">Three independent detection skills. Each lists the public reports & sources it was
    built from — click a link to read the original research.</p>
  <div class="grid cols">
    @for (s of skills(); track s.name) {
      <div class="card">
        <div class="row"><span class="badge {{ s.name }}">{{ s.name.toUpperCase() }}</span><b>{{ s.title }}</b></div>
        <p class="muted">{{ s.description }}</p>
        <div class="muted small">Techniques</div>
        <div class="row tags">@for (t of s.techniques; track t) { <span class="pill">{{ t }}</span> }</div>

        <div class="muted small rep-head">Reports & sources ({{ reports(s.name).length }})</div>
        <div class="reports">
          @for (r of reports(s.name); track r.url) {
            <div class="rep">
              <a [href]="r.url" target="_blank" rel="noopener" class="rep-title">{{ r.title }} ↗</a>
              <div class="rep-meta"><span class="pill src">{{ r.source }}</span>
                @for (i of (r.indicators || []).slice(0,3); track i) { <span class="tagx">{{ i }}</span> }</div>
              @if (r.note) { <div class="muted xs">{{ r.note }}</div> }
            </div>
          } @empty { <div class="muted xs">loading…</div> }
        </div>

        <button class="ghost sm" (click)="toggle(s.name)">{{ openFor===s.name ? 'Hide methodology' : 'View methodology' }}</button>
        @if (openFor===s.name && detail()) {
          <pre class="code">{{ detail().skill_md }}</pre>
          <div class="muted small">False-positive rules</div>
          <ul class="fp">@for (r of detail().rules?.false_positive_rules; track r) { <li>{{ r }}</li> }</ul>
        }
      </div>
    }
  </div>
  `,
  styles: [`
    .cols { grid-template-columns: repeat(3,1fr); margin-top: 16px; align-items: start; }
    .tags { gap: 6px; margin: 6px 0 10px; }
    .small { font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; }
    .xs { font-size: 11px; }
    .rep-head { margin-top: 12px; border-top: 1px solid var(--border); padding-top: 10px; }
    .reports { margin: 8px 0 12px; }
    .rep { padding: 8px 0; border-bottom: 1px solid var(--border); }
    .rep:last-child { border-bottom: none; }
    .rep-title { font-size: 13px; font-weight: 600; line-height: 1.3; display: block; }
    .rep-meta { display: flex; flex-wrap: wrap; gap: 5px; margin: 5px 0 3px; align-items: center; }
    .src { color: var(--accent); }
    .tagx { font-size: 10px; color: var(--muted); background: #0c1320; border: 1px solid var(--border); padding: 1px 6px; border-radius: 5px; }
    .fp { font-size: 12px; color: var(--muted); padding-left: 18px; }
    .fp li { margin: 4px 0; }
    @media (max-width:980px){ .cols{grid-template-columns:1fr;} }
  `],
})
export class Skills {
  private api = inject(Api);
  skills = signal<Skill[]>([]);
  detail = signal<any>(null);
  openFor = '';
  private details = signal<Record<string, any>>({});

  constructor() {
    this.api.skills().subscribe(list => {
      this.skills.set(list);
      for (const s of list) {
        this.api.skill(s.name).subscribe(d =>
          this.details.update(m => ({ ...m, [s.name]: d })));
      }
    });
  }
  reports(name: string): any[] {
    return this.details()[name]?.public_reports || [];
  }
  toggle(name: string) {
    if (this.openFor === name) { this.openFor = ''; return; }
    this.openFor = name;
    this.detail.set(this.details()[name] || null);
  }
}
