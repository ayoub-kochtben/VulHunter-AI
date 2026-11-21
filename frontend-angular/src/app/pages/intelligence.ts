import { Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Api } from '../api.service';

@Component({
  selector: 'page-intel',
  imports: [FormsModule],
  template: `
  <h1>Bug Bounty Intelligence</h1>
  <p class="muted">Collected public vulnerability knowledge, with source attribution. Used by RAG to
    provide context (never as proof).</p>

  <div class="grid cols3">
    @for (c of cats; track c) {
      <div class="card kpi-card" [class.sel]="category===c" (click)="setCat(c)">
        <div class="badge {{ c }}">{{ c.toUpperCase() }}</div>
        <div class="kpi">{{ counts()?.[c]?.real || 0 }}</div>
        <div class="muted small">real · {{ counts()?.[c]?.synthetic || 0 }} synthetic</div>
      </div>
    }
  </div>

  <div class="card">
    <h2>Semantic search (RAG)</h2>
    <div class="row">
      <select [(ngModel)]="searchCat" style="max-width:120px"><option value="xss">xss</option><option value="sqli">sqli</option><option value="idor">idor</option></select>
      <input [(ngModel)]="q" placeholder="e.g. single quote triggers database error" style="flex:1" (keyup.enter)="search()">
      <button (click)="search()">Search</button>
    </div>
    @for (r of results(); track $index) {
      <div class="res"><div class="row"><b class="clip">{{ r.title }}</b><div class="spacer"></div><span class="pill">{{ r.similarity }}</span></div>
        <div class="muted small">{{ r.source }}</div><a [href]="r.url" target="_blank" class="small">{{ r.url }}</a>
        <p class="small clip2">{{ r.text }}</p></div>
    }
  </div>

  <div class="card">
    <div class="row"><h2>Documents {{ category ? '· ' + category.toUpperCase() : '' }}</h2>
      <div class="spacer"></div>
      @if (category) { <button class="ghost sm" (click)="setCat('')">show all</button> }</div>
    <div class="scroll">
      <table>
        <thead><tr><th>Category</th><th>Title</th><th>Source</th><th>Type</th><th>Link</th></tr></thead>
        <tbody>@for (d of docs(); track d.id) {
          <tr>
            <td><span class="badge {{ d.category }}">{{ d.category.toUpperCase() }}</span></td>
            <td class="clip">{{ d.title }}</td>
            <td class="muted">{{ d.source }}</td>
            <td>@if (d.is_synthetic) { <span class="badge off">synthetic</span> } @else { <span class="badge ok">real</span> }</td>
            <td>@if (startsHttp(d.url)) { <a [href]="d.url" target="_blank">open</a> } @else { <span class="muted small">{{ d.url }}</span> }</td>
          </tr>
        }</tbody>
      </table>
    </div>
  </div>
  `,
  styles: [`
    .cols3 { grid-template-columns: repeat(3,1fr); margin: 16px 0; }
    .kpi-card { cursor: pointer; }
    .kpi-card.sel { border-color: var(--accent); }
    .small { font-size: 12px; } .clip { max-width: 360px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
    .clip2 { color: var(--muted); display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; }
    .res { border-bottom: 1px solid var(--border); padding: 9px 0; }
    @media (max-width:760px){ .cols3{grid-template-columns:1fr;} }
  `],
})
export class Intelligence {
  private api = inject(Api);
  cats = ['xss', 'sqli', 'idor'];
  counts = signal<any>(null);
  docs = signal<any[]>([]);
  results = signal<any[]>([]);
  category = ''; searchCat = 'sqli'; q = '';
  constructor() { this.load(); }
  load() { this.api.intel(this.category || undefined).subscribe(r => { this.counts.set(r.counts); this.docs.set(r.documents); }); }
  setCat(c: string) { this.category = c; this.load(); }
  search() { if (!this.q.trim()) return; this.api.ragSearch({ category: this.searchCat, query: this.q, top_k: 6 }).subscribe(r => this.results.set(r.results)); }
  startsHttp(u: string) { return /^https?:\/\//.test(u); }
}
