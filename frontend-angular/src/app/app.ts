import { Component, inject, signal } from '@angular/core';
import { RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { Api } from './api.service';

@Component({
  selector: 'app-root',
  imports: [RouterOutlet, RouterLink, RouterLinkActive],
  templateUrl: './app.html',
  styleUrl: './app.scss',
})
export class App {
  private api = inject(Api);
  llmOn = signal<boolean | null>(null);
  nav = [
    { path: '/dashboard', label: 'Dashboard', icon: '▣' },
    { path: '/new', label: 'New Investigation', icon: '＋' },
    { path: '/skills', label: 'Skills', icon: '◈' },
    { path: '/http', label: 'HTTP Analyzer', icon: '⇄' },
    { path: '/investigations', label: 'AI Investigation', icon: '◉' },
    { path: '/findings', label: 'Findings', icon: '⚑' },
    { path: '/intel', label: 'Bug Bounty Intel', icon: '◎' },
    { path: '/ml', label: 'ML Evaluation', icon: '∿' },
    { path: '/reports', label: 'Reports', icon: '▤' },
  ];
  constructor() {
    this.api.status().subscribe({
      next: (s) => this.llmOn.set(!!s?.llm?.available),
      error: () => this.llmOn.set(false),
    });
  }
}
