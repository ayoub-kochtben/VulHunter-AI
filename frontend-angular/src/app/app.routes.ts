import { Routes } from '@angular/router';

export const routes: Routes = [
  { path: '', pathMatch: 'full', redirectTo: 'dashboard' },
  { path: 'dashboard', loadComponent: () => import('./pages/dashboard').then(m => m.Dashboard) },
  { path: 'new', loadComponent: () => import('./pages/new-investigation').then(m => m.NewInvestigation) },
  { path: 'skills', loadComponent: () => import('./pages/skills').then(m => m.Skills) },
  { path: 'http', loadComponent: () => import('./pages/http-analyzer').then(m => m.HttpAnalyzer) },
  { path: 'investigations', loadComponent: () => import('./pages/ai-investigation').then(m => m.AiInvestigation) },
  { path: 'investigations/:id', loadComponent: () => import('./pages/ai-investigation').then(m => m.AiInvestigation) },
  { path: 'findings', loadComponent: () => import('./pages/findings').then(m => m.FindingsPage) },
  { path: 'intel', loadComponent: () => import('./pages/intelligence').then(m => m.Intelligence) },
  { path: 'ml', loadComponent: () => import('./pages/ml-evaluation').then(m => m.MlEvaluation) },
  { path: 'reports', loadComponent: () => import('./pages/reports').then(m => m.ReportsPage) },
  { path: 'reports/:id', loadComponent: () => import('./pages/reports').then(m => m.ReportsPage) },
  { path: '**', redirectTo: 'dashboard' },
];
