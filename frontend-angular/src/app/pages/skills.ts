import { Component, inject, signal } from '@angular/core';
import { Api, Skill } from '../api.service';

@Component({
  selector: 'page-skills',
  template: `
  <h1>Skills</h1>
  <p class="muted">Three independent, reusable detection skills sharing the same HTTP engine.</p>
  <div class="grid cols">
    @for (s of skills(); track s.name) {
      <div class="card">
        <div class="row"><span class="badge {{ s.name }}">{{ s.name.toUpperCase() }}</span><b>{{ s.title }}</b></div>
        <p class="muted">{{ s.description }}</p>
        <div class="muted small">Techniques</div>
        <div class="row tags">@for (t of s.techniques; track t) { <span class="pill">{{ t }}</span> }</div>
        <div class="metr">
          <span>📚 {{ s.public_reports }} reports</span>
          <span>🧠 {{ s.knowledge_files.length }} KB files</span>
          <span>{{ s.requires_active ? '⚡ active' : 'passive' }}</span>
        </div>
        <button class="ghost sm" (click)="open(s.name)">{{ detailFor===s.name ? 'Hide' : 'View methodology' }}</button>
        @if (detailFor===s.name && detail()) {
          <pre class="code">{{ detail().skill_md }}</pre>
          <div class="muted small">False-positive rules</div>
          <ul class="fp">@for (r of detail().rules?.false_positive_rules; track r) { <li>{{ r }}</li> }</ul>
        }
      </div>
    }
  </div>
  `,
  styles: [`
    .cols { grid-template-columns: repeat(3,1fr); margin-top: 16px; }
    .tags { gap: 6px; margin: 6px 0 10px; }
    .small { font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; }
    .metr { display: flex; gap: 12px; font-size: 12px; color: var(--muted); margin: 10px 0; }
    .fp { font-size: 12px; color: var(--muted); padding-left: 18px; }
    .fp li { margin: 4px 0; }
    @media (max-width:980px){ .cols{grid-template-columns:1fr;} }
  `],
})
export class Skills {
  private api = inject(Api);
  skills = signal<Skill[]>([]);
  detail = signal<any>(null);
  detailFor = '';
  constructor() { this.api.skills().subscribe(s => this.skills.set(s)); }
  open(name: string) {
    if (this.detailFor === name) { this.detailFor = ''; return; }
    this.detailFor = name;
    this.api.skill(name).subscribe(d => this.detail.set(d));
  }
}
