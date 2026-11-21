import { Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { DecimalPipe } from '@angular/common';
import { Api } from '../api.service';

@Component({
  selector: 'page-ml',
  imports: [FormsModule, DecimalPipe],
  template: `
  <h1>ML Evaluation</h1>
  <p class="muted">Observation classifier (TF-IDF + Logistic Regression). Predictions are hints for
    prioritization, never proof.</p>

  <div class="card note">
    ⚠ Metrics come from a held-out split of a mostly <b>synthetic bootstrap dataset</b>; they measure
    separability of templated examples, not real-world field accuracy. Append real labeled
    observations and retrain for meaningful numbers.
  </div>

  <div class="row" style="margin:14px 0"><button (click)="retrain()" [disabled]="training()">{{ training() ? 'Training…' : '↻ Retrain model' }}</button>
    <div class="spacer"></div>
    @if (metrics(); as m) { <span class="muted">trained {{ m.trained_at }}</span> }</div>

  @if (metrics(); as m) {
    <div class="grid kpis">
      <div class="card"><div class="muted">Accuracy</div><div class="kpi">{{ m.accuracy }}</div></div>
      <div class="card"><div class="muted">Precision (macro)</div><div class="kpi">{{ m.precision_macro }}</div></div>
      <div class="card"><div class="muted">Recall (macro)</div><div class="kpi">{{ m.recall_macro }}</div></div>
      <div class="card"><div class="muted">F1 (macro)</div><div class="kpi">{{ m.f1_macro }}</div></div>
    </div>
    <div class="muted small" style="margin:4px 0 16px">
      n={{ m.n_total }} ({{ m.n_train }} train / {{ m.n_test }} test) · synthetic fraction {{ m.synthetic_fraction }}</div>

    <div class="grid two">
      <div class="card">
        <h2>Confusion matrix</h2>
        <table class="cm">
          <thead><tr><th>actual \\ pred</th>@for (l of m.confusion_matrix.labels; track l) { <th>{{ l }}</th> }</tr></thead>
          <tbody>@for (row of m.confusion_matrix.matrix; track $index) {
            <tr><th>{{ m.confusion_matrix.labels[$index] }}</th>
              @for (v of row; track $index) { <td [class.diag]="$index === rowIdx(row, m)" [style.opacity]="v ? 1 : 0.3">{{ v }}</td> }</tr>
          }</tbody>
        </table>
      </div>
      <div class="card">
        <h2>Per-class metrics</h2>
        <table>
          <thead><tr><th>class</th><th>precision</th><th>recall</th><th>f1</th><th>support</th></tr></thead>
          <tbody>@for (c of classes(m); track c) {
            <tr><td><span class="badge {{ badge(c) }}">{{ c }}</span></td>
              <td>{{ m.per_class[c].precision | number }}</td><td>{{ m.per_class[c].recall | number }}</td>
              <td>{{ m.per_class[c]['f1-score'] | number }}</td><td>{{ m.per_class[c].support }}</td></tr>
          }</tbody>
        </table>
      </div>
    </div>
  } @else { <div class="card empty">Model not trained yet — click Retrain.</div> }

  <div class="card">
    <h2>Try the classifier</h2>
    <textarea [(ngModel)]="text" placeholder="sql_error GET /item param=id database error after single quote"></textarea>
    <button style="margin-top:8px" (click)="predict()">Predict</button>
    @if (pred(); as p) {
      <div class="row" style="margin-top:10px"><span class="badge {{ badge(p.label) }}">{{ p.label }}</span>
        <span class="pill">conf {{ p.confidence }}</span>@if (p.below_threshold) { <span class="badge off">below threshold → unknown</span> }</div>
      <div class="row probs">@for (kv of probs(p); track kv[0]) { <span class="pill">{{ kv[0] }}: {{ kv[1] }}</span> }</div>
    }
  </div>
  `,
  styles: [`
    .note { border-color: #ff9f4555; background: #ff9f4510; font-size: 13px; }
    .kpis { grid-template-columns: repeat(4,1fr); }
    .two { grid-template-columns: 1fr 1fr; margin: 16px 0; }
    .small { font-size: 12px; }
    .cm td, .cm th { text-align: center; }
    .cm .diag { color: var(--accent); font-weight: 700; }
    .probs { gap: 6px; margin-top: 8px; }
    @media (max-width:760px){ .kpis{grid-template-columns:1fr 1fr;} .two{grid-template-columns:1fr;} }
  `],
})
export class MlEvaluation {
  private api = inject(Api);
  metrics = signal<any>(null);
  pred = signal<any>(null);
  training = signal(false);
  text = 'sql_error GET /item param=id database error after single quote';
  constructor() { this.loadMetrics(); }
  loadMetrics() { this.api.mlMetrics().subscribe({ next: m => this.metrics.set(m), error: () => this.metrics.set(null) }); }
  retrain() { this.training.set(true); this.api.mlTrain().subscribe({ next: m => { this.metrics.set(m); this.training.set(false); }, error: () => this.training.set(false) }); }
  predict() { this.api.mlPredict(this.text).subscribe(p => this.pred.set(p)); }
  classes(m: any) { return m.classes.filter((c: string) => m.per_class[c]); }
  probs(p: any) { return Object.entries(p.probabilities); }
  badge(c: string) { return ['xss', 'sqli', 'idor'].includes(c) ? c : 'off'; }
  rowIdx(row: any[], m: any) { return m.confusion_matrix.matrix.indexOf(row); }
}
