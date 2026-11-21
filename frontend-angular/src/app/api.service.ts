import { Injectable, inject } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';

export interface Target {
  id: string; name: string; base_url: string; environment: string;
  allowed_hosts: string[]; allowed_path_prefixes: string[]; excluded_paths: string[];
  active_testing_authorized: boolean; rate_limit_rps: number; max_requests: number;
  authorization_note: string; test_accounts: any[]; created_at: string;
}
export interface Skill {
  name: string; title: string; description: string; techniques: string[];
  knowledge_files: string[]; public_reports: number; requires_active: boolean; options: any;
}
export interface Investigation {
  id: string; target_id: string; skill: string; mode: string; status: string; progress: number;
  steps: Step[]; summary?: any; llm_analysis?: any; rag_results?: any[]; ml_predictions?: any[];
  scanner_results?: any; requests_used?: number; error?: string; created_at: string; finished_at?: string;
  running?: boolean;
}
export interface Step { ts: string; level: string; message: string; }
export interface Finding {
  id: string; investigation_id: string; category: string; title: string; endpoint: string;
  parameter?: string; status: string; severity: string; confidence: number; evidence: any[];
  related_reports: any[]; ml_prediction?: any; sources: string[]; risk: string; remediation: string;
}

@Injectable({ providedIn: 'root' })
export class Api {
  private http = inject(HttpClient);
  private base = '/api';

  status(): Observable<any> { return this.http.get(`${this.base}/status`); }

  // targets & scope
  targets(): Observable<Target[]> { return this.http.get<Target[]>(`${this.base}/targets`); }
  createTarget(body: any): Observable<Target> { return this.http.post<Target>(`${this.base}/targets`, body); }
  updateScope(id: string, body: any): Observable<Target> { return this.http.patch<Target>(`${this.base}/targets/${id}/scope`, body); }
  scopeCheck(body: any): Observable<any> { return this.http.post(`${this.base}/scope/check`, body); }

  // skills
  skills(): Observable<Skill[]> { return this.http.get<Skill[]>(`${this.base}/skills`); }
  skill(name: string): Observable<any> { return this.http.get(`${this.base}/skills/${name}`); }

  // investigations
  investigations(): Observable<Investigation[]> { return this.http.get<Investigation[]>(`${this.base}/investigations`); }
  investigation(id: string): Observable<Investigation> { return this.http.get<Investigation>(`${this.base}/investigations/${id}`); }
  investigationStatus(id: string): Observable<any> { return this.http.get(`${this.base}/investigations/${id}/status`); }
  startInvestigation(body: any): Observable<any> { return this.http.post(`${this.base}/investigations`, body); }
  stopInvestigation(id: string): Observable<any> { return this.http.post(`${this.base}/investigations/${id}/stop`, {}); }
  findings(id: string): Observable<Finding[]> { return this.http.get<Finding[]>(`${this.base}/investigations/${id}/findings`); }
  exchanges(id: string): Observable<any[]> { return this.http.get<any[]>(`${this.base}/investigations/${id}/exchanges`); }

  // global findings
  allFindings(q: { status?: string; category?: string } = {}): Observable<Finding[]> {
    const p = new URLSearchParams(q as any).toString();
    return this.http.get<Finding[]>(`${this.base}/findings?${p}`);
  }

  // http analyzer
  probe(body: any): Observable<any> { return this.http.post(`${this.base}/http/probe`, body); }

  // rag / intel
  ragSearch(body: any): Observable<any> { return this.http.post(`${this.base}/rag/search`, body); }
  intel(category?: string): Observable<any> {
    return this.http.get(`${this.base}/intel${category ? '?category=' + category : ''}`);
  }

  // ml
  mlStatus(): Observable<any> { return this.http.get(`${this.base}/ml/status`); }
  mlMetrics(): Observable<any> { return this.http.get(`${this.base}/ml/metrics`); }
  mlPredict(text: string): Observable<any> { return this.http.post(`${this.base}/ml/predict`, { text }); }
  mlTrain(): Observable<any> { return this.http.post(`${this.base}/ml/train`, {}); }

  // reports
  report(id: string): Observable<any> { return this.http.get(`${this.base}/reports/${id}`); }
  reportPdfUrl(id: string): string { return `${this.base}/reports/${id}/pdf`; }
}
