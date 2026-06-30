import React, { useEffect, useMemo, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { BrowserRouter } from 'react-router-dom';
import {
    Activity,
    Archive,
    BarChart3,
    Boxes,
    ChevronRight,
    Code2,
    Command,
    Download,
    ExternalLink,
    FileJson,
    FileText,
    Globe2,
    History,
    Layers,
    ListFilter,
    Loader2,
    Lock,
    PanelRightOpen,
    Search,
    Shield,
    Sparkles,
    TerminalSquare,
    X,
} from 'lucide-react';
import ReactECharts from 'echarts-for-react';

const bootstrap = window.HERMES_BOOTSTRAP || {};
const queryClient = new QueryClient();
const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || '';
const historyKey = 'hermes.dashboard.history.v1';

function App() {
    return (
        <QueryClientProvider client={queryClient}>
            <BrowserRouter>
                <HermesConsole />
            </BrowserRouter>
        </QueryClientProvider>
    );
}

function HermesConsole() {
    const [mode, setMode] = useState('code');
    const [analysis, setAnalysis] = useState(null);
    const [job, setJob] = useState(null);
    const [error, setError] = useState('');
    const [loading, setLoading] = useState(false);
    const [activeSection, setActiveSection] = useState('summary');
    const [selectedFinding, setSelectedFinding] = useState(null);
    const [commandOpen, setCommandOpen] = useState(false);
    const [history, setHistory] = useState(readHistory);
    const [filters, setFilters] = useState({ severity: 'ALL', status: 'ALL', query: '' });
    const searchRef = useRef(null);

    const endpoints = bootstrap.endpoints || {};
    const hasResult = Boolean(analysis);
    const isBusy = loading || Boolean(job);

    useEffect(() => {
        const onKeyDown = (event) => {
            if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
                event.preventDefault();
                setCommandOpen(true);
            }
            if (event.key === 'Escape') {
                setCommandOpen(false);
                setSelectedFinding(null);
            }
            if (event.key === '/' && hasResult) {
                const target = event.target;
                const isTyping = ['INPUT', 'TEXTAREA', 'SELECT'].includes(target?.tagName || '');
                if (!isTyping) {
                    event.preventDefault();
                    setActiveSection('findings');
                    window.setTimeout(() => searchRef.current?.focus(), 80);
                }
            }
        };

        window.addEventListener('keydown', onKeyDown);
        return () => window.removeEventListener('keydown', onKeyDown);
    }, [hasResult]);

    useEffect(() => {
        if (!job?.id) {
            return undefined;
        }

        const timer = window.setInterval(async () => {
            try {
                const payload = await fetchJson(`${endpoints.job}/${job.id}`);
                setJob((current) => current ? { ...current, status: payload.status } : current);

                if (payload.status === 'completed' && payload.analysis) {
                    finishAnalysis(payload.analysis);
                    setJob(null);
                }
                if (payload.status === 'failed') {
                    setError(payload.error || 'A auditoria de URL falhou.');
                    setJob(null);
                }
            } catch (pollError) {
                setError(pollError.message);
                setJob(null);
            }
        }, 2500);

        return () => window.clearInterval(timer);
    }, [job?.id]);

    const finishAnalysis = (payload) => {
        setAnalysis(payload);
        setActiveSection('summary');
        setSelectedFinding(null);
        setFilters({ severity: 'ALL', status: 'ALL', query: '' });
        setError('');
        setHistory((current) => {
            const next = [
                {
                    id: `${Date.now()}`,
                    kind: payload.kind,
                    title: payload.title,
                    target: payload.target,
                    findings: payload.findings?.length || payload.summary?.advisories_found || 0,
                    createdAt: new Date().toISOString(),
                },
                ...current,
            ].slice(0, 8);
            localStorage.setItem(historyKey, JSON.stringify(next));
            return next;
        });
    };

    const submitCode = async (form) => {
        setLoading(true);
        setError('');
        try {
            finishAnalysis(await postForm(endpoints.code, new FormData(form)));
        } catch (submitError) {
            setError(submitError.message);
        } finally {
            setLoading(false);
        }
    };

    const submitUrl = async (form) => {
        setLoading(true);
        setError('');
        try {
            const payload = await postForm(endpoints.url, new FormData(form));
            setJob({ id: payload.job_id, status: payload.status || 'queued' });
        } catch (submitError) {
            setError(submitError.message);
        } finally {
            setLoading(false);
        }
    };

    const submitDependencies = async (form) => {
        setLoading(true);
        setError('');
        try {
            finishAnalysis(await postForm(endpoints.dependencies, new FormData(form)));
        } catch (submitError) {
            setError(submitError.message);
        } finally {
            setLoading(false);
        }
    };

    const runExport = (format) => {
        if (!analysis?.context) {
            return;
        }

        const form = document.createElement('form');
        form.method = 'POST';
        form.action = endpoints.export;
        form.style.display = 'none';
        form.appendChild(hiddenInput('_token', csrfToken));
        form.appendChild(hiddenInput('format', format));
        form.appendChild(hiddenInput('report_context', JSON.stringify(analysis.context)));
        document.body.appendChild(form);
        form.submit();
        form.remove();
    };

    const commandActions = [
        { label: 'Nova análise', icon: Sparkles, action: () => { setAnalysis(null); setJob(null); setError(''); } },
        { label: 'Analisar código', icon: Code2, action: () => { setAnalysis(null); setMode('code'); } },
        { label: 'Auditar URL', icon: Globe2, action: () => { setAnalysis(null); setMode('url'); } },
        { label: 'Auditar dependências', icon: Boxes, action: () => { setAnalysis(null); setMode('dependencies'); } },
        { label: 'Abrir findings', icon: ListFilter, disabled: !hasResult, action: () => setActiveSection('findings') },
        { label: 'Exportar JSON', icon: FileJson, disabled: !hasResult, action: () => runExport('json') },
        { label: 'Exportar HTML', icon: FileText, disabled: !hasResult, action: () => runExport('html') },
        { label: 'Exportar SARIF', icon: Download, disabled: !hasResult || analysis?.kind === 'dependencies', action: () => runExport('sarif') },
    ];

    return (
        <div className={hasResult || job ? 'app-shell' : 'intake-page'}>
            {hasResult || job ? (
                <ConsoleLayout
                    analysis={analysis}
                    job={job}
                    activeSection={activeSection}
                    setActiveSection={setActiveSection}
                    onNew={() => { setAnalysis(null); setJob(null); setError(''); }}
                    onCommand={() => setCommandOpen(true)}
                >
                    {job && <JobStatus job={job} />}
                    {error && <Alert message={error} />}
                    {analysis && (
                        <ResultsView
                            analysis={analysis}
                            activeSection={activeSection}
                            filters={filters}
                            setFilters={setFilters}
                            searchRef={searchRef}
                            selectedFinding={selectedFinding}
                            setSelectedFinding={setSelectedFinding}
                            onExport={runExport}
                        />
                    )}
                </ConsoleLayout>
            ) : (
                <IntakeHome
                    mode={mode}
                    setMode={setMode}
                    loading={isBusy}
                    error={error}
                    history={history}
                    submitCode={submitCode}
                    submitUrl={submitUrl}
                    submitDependencies={submitDependencies}
                    onCommand={() => setCommandOpen(true)}
                />
            )}
            <CommandPalette open={commandOpen} actions={commandActions} onClose={() => setCommandOpen(false)} />
        </div>
    );
}

function IntakeHome({ mode, setMode, loading, error, history, submitCode, submitUrl, submitDependencies, onCommand }) {
    const samples = bootstrap.sampleTargets || {};

    return (
        <main className="intake-main">
            <button className="icon-button command-entry" type="button" onClick={onCommand} title="Abrir comandos">
                <Command size={17} />
            </button>
            <section className="hero-brand">
                <img src="/hermes/hermes_logo.png" alt="Hermes" className="hero-logo" />
                <p>Hermes SAST</p>
                <h1>Nova análise</h1>
            </section>

            <section className="intake-card">
                <ModeTabs mode={mode} setMode={setMode} />
                {error && <Alert message={error} />}

                {mode === 'code' && (
                    <form className="form-grid" onSubmit={(event) => { event.preventDefault(); submitCode(event.currentTarget); }}>
                        <div className="segmented">
                            <label><input type="radio" name="source" value="sample" defaultChecked /> Amostra</label>
                            <label><input type="radio" name="source" value="path" /> Caminho local</label>
                            <label><input type="radio" name="source" value="upload" /> Upload</label>
                        </div>
                        <div className="grid-two">
                            <Field label="Amostra">
                                <select name="sample">
                                    {Object.keys(samples).map((sample) => <option key={sample} value={sample}>{sample}</option>)}
                                </select>
                            </Field>
                            <Field label="Profundidade">
                                <select name="mode" defaultValue="deep">
                                    <option value="deep">deep</option>
                                    <option value="quick">quick</option>
                                </select>
                            </Field>
                        </div>
                        <Field label="Arquivo, pasta ou diff local">
                            <input name="path" placeholder="C:\\DEV\\meu-projeto ou C:\\DEV\\diff.patch" />
                        </Field>
                        <Field label="Upload rápido">
                            <input type="file" name="file" accept=".py,.html,.htm,.js,.diff,.json,.txt,.env" />
                        </Field>
                        <PrimaryButton loading={loading} label="Executar análise de código" />
                    </form>
                )}

                {mode === 'url' && (
                    <form className="form-grid" onSubmit={(event) => { event.preventDefault(); submitUrl(event.currentTarget); }}>
                        <Field label="URL pública">
                            <input type="url" name="url" placeholder="https://app.exemplo.com/login" required />
                        </Field>
                        <div className="grid-four">
                            <Field label="Timeout"><input type="number" name="timeout" defaultValue="10" min="1" max="60" /></Field>
                            <Field label="Redirects"><input type="number" name="max_redirects" defaultValue="5" min="0" max="20" /></Field>
                            <Field label="Bundles"><input type="number" name="max_assets" defaultValue="30" min="0" max="200" /></Field>
                            <Field label="Resposta KB"><input type="number" name="max_response_kb" defaultValue="2048" min="64" max="10240" /></Field>
                        </div>
                        <div className="check-grid">
                            <label><input type="checkbox" name="include_third_party_assets" value="1" /> Bundles de terceiros</label>
                            <label><input type="checkbox" name="expand_public_surface" value="1" /> Expandir ativos públicos</label>
                            <label><input type="checkbox" name="allow_private_network" value="1" /> Permitir rede privada</label>
                        </div>
                        <Field label="Máximo de hosts públicos">
                            <input type="number" name="max_public_hosts" defaultValue="20" min="0" max="100" />
                        </Field>
                        <PrimaryButton loading={loading} label="Executar auditoria de URL" />
                    </form>
                )}

                {mode === 'dependencies' && (
                    <form className="form-grid" onSubmit={(event) => { event.preventDefault(); submitDependencies(event.currentTarget); }}>
                        <Field label="Diretório ou manifest">
                            <input name="path" defaultValue={bootstrap.projectRoot || ''} placeholder="C:\\DEV\\meu-projeto" required />
                        </Field>
                        <Field label="Timeout da consulta OSV">
                            <input type="number" name="timeout" defaultValue="20" min="5" max="120" />
                        </Field>
                        <PrimaryButton loading={loading} label="Executar auditoria de dependências" />
                    </form>
                )}
            </section>

            {history.length > 0 && (
                <section className="history-strip">
                    <div className="section-title"><History size={16} /> Histórico recente</div>
                    <div className="history-list">
                        {history.map((item) => (
                            <article key={item.id}>
                                <span>{kindLabel(item.kind)}</span>
                                <strong>{item.target}</strong>
                                <small>{item.findings} achados</small>
                            </article>
                        ))}
                    </div>
                </section>
            )}
        </main>
    );
}

function ConsoleLayout({ analysis, job, activeSection, setActiveSection, onNew, onCommand, children }) {
    const sections = [
        ['summary', 'Resumo', Activity],
        ['findings', 'Findings', ListFilter],
        ['coverage', 'Cobertura', Shield],
        ['surface', 'Attack Surface', Globe2],
        ['dependencies', 'Dependências', Boxes],
        ['exports', 'Exportações', Download],
    ];

    return (
        <>
            <aside className="sidebar">
                <div className="side-brand">
                    <img src="/hermes/hermes_logo.png" alt="Hermes" />
                    <div>
                        <span>Hermes SAST</span>
                        <strong>Control Plane</strong>
                    </div>
                </div>
                <nav className="side-nav">
                    {sections.map(([id, label, Icon]) => (
                        <button
                            key={id}
                            className={activeSection === id ? 'active' : ''}
                            type="button"
                            onClick={() => setActiveSection(id)}
                        >
                            <Icon size={16} /> {label}
                        </button>
                    ))}
                </nav>
                <div className="side-card">
                    <span>Alvo</span>
                    <strong>{analysis?.target || job?.id || 'Job em andamento'}</strong>
                </div>
                <div className="side-actions">
                    <button className="button ghost" type="button" onClick={onCommand}><Command size={16} /> Comandos</button>
                    <button className="button ghost" type="button" onClick={onNew}><Sparkles size={16} /> Nova análise</button>
                </div>
            </aside>
            <main className="workspace">
                <header className="topbar">
                    <div>
                        <span>{analysis?.kind ? kindLabel(analysis.kind) : 'Auditoria em andamento'}</span>
                        <h2>{analysis?.title || 'Processando análise'}</h2>
                    </div>
                    <div className="topbar-badges">
                        <span>React</span>
                        <span>Laravel API</span>
                        <span>Python Engine</span>
                    </div>
                </header>
                {children}
            </main>
        </>
    );
}

function ResultsView({ analysis, activeSection, filters, setFilters, searchRef, selectedFinding, setSelectedFinding, onExport }) {
    const findings = analysis.findings || [];
    const filteredFindings = useMemo(() => {
        const query = filters.query.trim().toLowerCase();
        return findings.filter((finding) => {
            if (filters.severity !== 'ALL' && finding.severity !== filters.severity) return false;
            if (filters.status !== 'ALL' && finding.validation_status !== filters.status) return false;
            if (!query) return true;
            return [finding.type, finding.category, finding.file, finding.evidence, finding.owasp, finding.cwe]
                .join(' ')
                .toLowerCase()
                .includes(query);
        });
    }, [findings, filters]);

    return (
        <>
            {activeSection === 'summary' && <SummaryPanel analysis={analysis} />}
            {activeSection === 'findings' && (
                <FindingsPanel
                    findings={filteredFindings}
                    filters={filters}
                    setFilters={setFilters}
                    searchRef={searchRef}
                    setSelectedFinding={setSelectedFinding}
                />
            )}
            {activeSection === 'coverage' && <CoveragePanel coverage={analysis.coverage || []} summary={analysis.summary || {}} />}
            {activeSection === 'surface' && <SurfacePanel surface={analysis.surface || {}} />}
            {activeSection === 'dependencies' && <DependenciesPanel dependencies={analysis.dependencies || {}} />}
            {activeSection === 'exports' && <ExportsPanel analysis={analysis} onExport={onExport} />}
            <FindingDrawer finding={selectedFinding} onClose={() => setSelectedFinding(null)} />
        </>
    );
}

function SummaryPanel({ analysis }) {
    const summary = analysis.summary || {};
    const isDependencies = analysis.kind === 'dependencies';
    const findings = analysis.findings || [];
    const severity = summary.severity_breakdown || {};
    const priorityFindings = findings
        .filter((finding) => ['CRITICAL', 'HIGH'].includes(finding.severity))
        .slice(0, 5);
    const typeCounts = countBy(findings, 'type').slice(0, 6);
    const categoryCounts = countBy(findings, 'category').slice(0, 6);
    const totalFindings = Math.max(1, findings.length);
    const donut = {
        tooltip: { trigger: 'item' },
        backgroundColor: 'transparent',
        series: [{
            type: 'pie',
            radius: ['58%', '78%'],
            avoidLabelOverlap: true,
            label: { color: '#d7e4f4' },
            data: [
                { name: 'Critical', value: severity.CRITICAL || 0, itemStyle: { color: '#ef4444' } },
                { name: 'High', value: severity.HIGH || 0, itemStyle: { color: '#f97316' } },
                { name: 'Medium', value: severity.MEDIUM || 0, itemStyle: { color: '#f59e0b' } },
                { name: 'Low', value: severity.LOW || 0, itemStyle: { color: '#22c55e' } },
            ],
        }],
    };

    return (
        <section className="panel-grid">
            <article className="panel wide">
                <div className="panel-heading">
                    <span>Resumo</span>
                    <h3>{analysis.target}</h3>
                </div>
                <div className="metric-grid">
                    {isDependencies ? (
                        <>
                            <Metric label="Componentes" value={summary.components_discovered || 0} />
                            <Metric label="Consultados" value={summary.components_checked || 0} />
                            <Metric label="Afetados" value={summary.components_affected || 0} tone="high" />
                            <Metric label="Advisories" value={summary.advisories_found || 0} tone="medium" />
                        </>
                    ) : (
                        <>
                            <Metric label="Findings" value={summary.findings || 0} />
                            <Metric label="Risk score" value={summary.risk_score ?? 0} tone="medium" />
                            <Metric label="Project score" value={summary.project_score ?? 100} tone="low" />
                            <Metric label="Validados" value={summary.validated || 0} />
                        </>
                    )}
                </div>
            </article>
            {!isDependencies && (
                <article className="panel chart-panel">
                    <div className="panel-heading compact"><span>Severidade</span><h3>Distribuição</h3></div>
                    <ReactECharts option={donut} style={{ height: 250 }} />
                </article>
            )}
            {!isDependencies && (
                <>
                    <article className="panel">
                        <div className="panel-heading compact"><span>Triagem</span><h3>Prioridade agora</h3></div>
                        <div className="triage-stack">
                            <SeverityBars severity={severity} total={totalFindings} />
                            <div className="validation-card">
                                <div>
                                    <span>Prováveis reais</span>
                                    <strong>{summary.likely_true_positive || 0}</strong>
                                </div>
                                <div>
                                    <span>Precisam revisão</span>
                                    <strong>{summary.needs_review || 0}</strong>
                                </div>
                            </div>
                        </div>
                    </article>
                    <article className="panel">
                        <div className="panel-heading compact"><span>Top riscos</span><h3>Tipos e categorias</h3></div>
                        <RankList title="Tipos" items={typeCounts} />
                        <RankList title="Categorias" items={categoryCounts} />
                    </article>
                    <article className="panel wide">
                        <div className="panel-heading compact"><span>Ações</span><h3>Fila de correção</h3></div>
                        <RemediationQueue findings={priorityFindings} />
                    </article>
                </>
            )}
            {isDependencies && (
                <article className="panel wide">
                    <div className="panel-heading compact"><span>Ações</span><h3>Tratativa de dependências</h3></div>
                    <DependencyActionStrip summary={summary} />
                </article>
            )}
        </section>
    );
}

function SeverityBars({ severity, total }) {
    const rows = [
        ['CRITICAL', severity.CRITICAL || 0],
        ['HIGH', severity.HIGH || 0],
        ['MEDIUM', severity.MEDIUM || 0],
        ['LOW', severity.LOW || 0],
    ];

    return (
        <div className="severity-bars">
            {rows.map(([label, value]) => (
                <div key={label}>
                    <span>{label}</span>
                    <div className="bar-track"><i className={label.toLowerCase()} style={{ width: `${Math.max(4, (value / total) * 100)}%` }} /></div>
                    <strong>{value}</strong>
                </div>
            ))}
        </div>
    );
}

function RankList({ title, items }) {
    return (
        <div className="rank-list">
            <span>{title}</span>
            {items.length === 0 && <p className="empty-text">Sem dados suficientes.</p>}
            {items.map((item) => (
                <div key={item.label}>
                    <strong>{item.label}</strong>
                    <em>{item.count}</em>
                </div>
            ))}
        </div>
    );
}

function RemediationQueue({ findings }) {
    if (findings.length === 0) {
        return <p className="empty-text">Nenhum achado crítico ou alto para priorizar agora.</p>;
    }

    return (
        <div className="remediation-list">
            {findings.map((finding, index) => (
                <article key={`${finding.fingerprint || finding.type}-${index}`}>
                    <SeverityBadge value={finding.severity} />
                    <div>
                        <strong>{finding.type}</strong>
                        <span>{finding.file}:{finding.line}</span>
                        <p>{finding.fix_suggestion || finding.recommendation}</p>
                    </div>
                </article>
            ))}
        </div>
    );
}

function DependencyActionStrip({ summary }) {
    return (
        <div className="action-strip">
            <article><Boxes size={18} /><strong>{summary.components_checked || 0}</strong><span>componentes consultados</span></article>
            <article><Shield size={18} /><strong>{summary.components_affected || 0}</strong><span>componentes afetados</span></article>
            <article><Layers size={18} /><strong>{summary.components_skipped || 0}</strong><span>sem versão exata ou suporte</span></article>
        </div>
    );
}

function FindingsPanel({ findings, filters, setFilters, searchRef, setSelectedFinding }) {
    return (
        <section className="panel">
            <div className="panel-heading row">
                <div><span>Findings</span><h3>{findings.length} achados filtrados</h3></div>
                <div className="filters">
                    <Search size={16} />
                    <input ref={searchRef} value={filters.query} onChange={(event) => setFilters({ ...filters, query: event.target.value })} placeholder="Buscar" />
                    <select value={filters.severity} onChange={(event) => setFilters({ ...filters, severity: event.target.value })}>
                        <option value="ALL">Severidade</option>
                        <option value="CRITICAL">Critical</option>
                        <option value="HIGH">High</option>
                        <option value="MEDIUM">Medium</option>
                        <option value="LOW">Low</option>
                    </select>
                    <select value={filters.status} onChange={(event) => setFilters({ ...filters, status: event.target.value })}>
                        <option value="ALL">Status</option>
                        <option value="likely_true_positive">Provável real</option>
                        <option value="needs_review">Revisar</option>
                    </select>
                </div>
            </div>
            <div className="table-wrap">
                <table>
                    <thead><tr><th>Sev</th><th>Tipo</th><th>Arquivo</th><th>OWASP</th><th>Confiança</th><th></th></tr></thead>
                    <tbody>
                        {findings.length === 0 && <tr><td colSpan="6" className="empty-row">Nenhum finding neste filtro.</td></tr>}
                        {findings.map((finding, index) => (
                            <tr key={`${finding.fingerprint || finding.type}-${index}`}>
                                <td><SeverityBadge value={finding.severity} /></td>
                                <td><strong>{finding.type}</strong><small>{finding.category}</small></td>
                                <td className="path-cell">{finding.file}:{finding.line}</td>
                                <td>{finding.owasp}<small>{finding.cwe}</small></td>
                                <td>{finding.confidence}<small>{finding.validation_status}</small></td>
                                <td><button className="icon-button" type="button" onClick={() => setSelectedFinding(finding)} title="Detalhes"><PanelRightOpen size={17} /></button></td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>
        </section>
    );
}

function CoveragePanel({ coverage, summary }) {
    return (
        <section className="panel">
            <div className="panel-heading"><span>Cobertura OWASP</span><h3>Controles mapeados</h3></div>
            <div className="table-wrap">
                <table>
                    <thead><tr><th>OWASP</th><th>Regras</th><th>Detectado</th></tr></thead>
                    <tbody>
                        {coverage.length === 0 && <tr><td colSpan="3" className="empty-row">Sem matriz OWASP para esta análise.</td></tr>}
                        {coverage.map((row) => (
                            <tr key={row.owasp}>
                                <td>{row.owasp}</td>
                                <td>{(row.rules || []).join(', ')}</td>
                                <td>{row.detected ? 'Sim' : 'Não'}</td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>
            <div className="inline-facts">
                {(summary.top_categories || []).map((item) => <span key={item}>{item}</span>)}
                {(summary.top_types || []).map((item) => <span key={item}>{item}</span>)}
            </div>
        </section>
    );
}

function SurfacePanel({ surface }) {
    const routes = surface.routes || [];
    const hosts = surface.subdomains || [];
    const signals = surface.exposure_signals || [];

    return (
        <section className="panel-grid">
            <article className="panel"><div className="panel-heading"><span>Hosts</span><h3>{hosts.length} observados</h3></div><TagList items={hosts} /></article>
            <article className="panel"><div className="panel-heading"><span>Sinais</span><h3>{signals.length} exposições</h3></div><TagList items={signals.map((signal) => signal.title || signal)} /></article>
            <article className="panel wide">
                <div className="panel-heading"><span>Rotas</span><h3>{routes.length} caminhos</h3></div>
                <div className="route-list">
                    {routes.length === 0 && <p className="empty-text">Sem inventário de superfície para esta análise.</p>}
                    {routes.slice(0, 60).map((route) => <span key={route.url}>{route.category || 'route'} <ChevronRight size={13} /> {route.url}</span>)}
                </div>
            </article>
        </section>
    );
}

function DependenciesPanel({ dependencies }) {
    const advisories = dependencies.advisories || [];
    const skipped = dependencies.skipped_components || [];

    return (
        <section className="panel">
            <div className="panel-heading"><span>Dependências</span><h3>{advisories.length} advisories</h3></div>
            <div className="table-wrap">
                <table>
                    <thead><tr><th>Sev</th><th>Pacote</th><th>Versão</th><th>Advisory</th><th>Resumo</th></tr></thead>
                    <tbody>
                        {advisories.length === 0 && <tr><td colSpan="5" className="empty-row">Nenhum advisory retornado.</td></tr>}
                        {advisories.map((row, index) => (
                            <tr key={`${row.id}-${index}`}>
                                <td><SeverityBadge value={row.severity} /></td>
                                <td>{row.name}<small>{row.ecosystem}</small></td>
                                <td>{row.version}</td>
                                <td><a href={row.url} target="_blank" rel="noreferrer">{row.id} <ExternalLink size={12} /></a></td>
                                <td>{row.summary}</td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>
            {skipped.length > 0 && <p className="empty-text">{skipped.length} componente(s) ignorados por ecossistema sem suporte ou versão não fixa.</p>}
        </section>
    );
}

function ExportsPanel({ analysis, onExport }) {
    const formats = analysis.exports?.formats || ['json', 'html'];
    return (
        <section className="panel">
            <div className="panel-heading"><span>Exportações</span><h3>Relatórios disponíveis</h3></div>
            <div className="export-grid">
                {formats.map((format) => (
                    <button key={format} className="export-card" type="button" onClick={() => onExport(format)}>
                        <Archive size={20} />
                        <strong>{format.toUpperCase()}</strong>
                        <span>Gerar relatório</span>
                    </button>
                ))}
            </div>
        </section>
    );
}

function FindingDrawer({ finding, onClose }) {
    if (!finding) return null;

    return (
        <aside className="drawer">
            <button className="icon-button close" type="button" onClick={onClose} title="Fechar"><X size={18} /></button>
            <span className="drawer-kicker">{finding.category}</span>
            <h3>{finding.type}</h3>
            <SeverityBadge value={finding.severity} />
            <dl>
                <dt>Arquivo</dt><dd>{finding.full_path || finding.file}:{finding.line}</dd>
                <dt>OWASP / CWE</dt><dd>{finding.owasp} / {finding.cwe}</dd>
                <dt>Confiança</dt><dd>{finding.confidence} — {finding.confidence_reason}</dd>
                <dt>Source</dt><dd>{finding.source || '-'}</dd>
                <dt>Sink</dt><dd>{finding.sink || '-'}</dd>
                <dt>Evidência</dt><dd><code>{finding.evidence}</code></dd>
                <dt>Correção</dt><dd>{finding.fix_suggestion || finding.recommendation}</dd>
            </dl>
        </aside>
    );
}

function CommandPalette({ open, actions, onClose }) {
    if (!open) return null;
    return (
        <div className="command-overlay" onClick={onClose}>
            <section className="command-panel" onClick={(event) => event.stopPropagation()}>
                <div className="command-header"><Command size={18} /><strong>Comandos</strong><button type="button" onClick={onClose}><X size={16} /></button></div>
                <div className="command-list">
                    {actions.map(({ label, icon: Icon, action, disabled }) => (
                        <button key={label} type="button" disabled={disabled} onClick={() => { action(); onClose(); }}>
                            <Icon size={17} /> {label}
                        </button>
                    ))}
                </div>
            </section>
        </div>
    );
}

function ModeTabs({ mode, setMode }) {
    const tabs = [
        ['code', 'Código', Code2],
        ['url', 'URL', Globe2],
        ['dependencies', 'Dependências', Boxes],
    ];
    return (
        <div className="mode-tabs">
            {tabs.map(([id, label, Icon]) => (
                <button key={id} type="button" className={mode === id ? 'active' : ''} onClick={() => setMode(id)}>
                    <Icon size={16} /> {label}
                </button>
            ))}
        </div>
    );
}

function Field({ label, children }) {
    return <label className="field"><span>{label}</span>{children}</label>;
}

function PrimaryButton({ loading, label }) {
    return <button className="primary-button" type="submit" disabled={loading}>{loading ? <Loader2 className="spin" size={16} /> : <TerminalSquare size={16} />}{label}</button>;
}

function Alert({ message }) {
    return <div className="alert"><Lock size={16} /><span>{message}</span></div>;
}

function JobStatus({ job }) {
    return (
        <section className="panel job-panel">
            <Loader2 className="spin" size={22} />
            <div><span>Auditoria de URL</span><h3>{job.status === 'queued' ? 'Na fila' : 'Executando'}</h3><p>Job {job.id}</p></div>
        </section>
    );
}

function Metric({ label, value, tone = '' }) {
    return <div className={`metric ${tone}`}><span>{label}</span><strong>{value}</strong></div>;
}

function SeverityBadge({ value }) {
    return <span className={`severity ${String(value || 'unknown').toLowerCase()}`}>{value || 'UNKNOWN'}</span>;
}

function TagList({ items }) {
    if (!items?.length) return <p className="empty-text">Nenhum item registrado.</p>;
    return <div className="tag-list">{items.slice(0, 50).map((item) => <span key={item}>{item}</span>)}</div>;
}

function kindLabel(kind) {
    return { code: 'Código', url: 'URL Audit', dependencies: 'Dependências' }[kind] || 'Análise';
}

function countBy(items, field) {
    const counts = new Map();
    items.forEach((item) => {
        const label = item[field] || 'Não classificado';
        counts.set(label, (counts.get(label) || 0) + 1);
    });

    return [...counts.entries()]
        .map(([label, count]) => ({ label, count }))
        .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
}

function readHistory() {
    try {
        const parsed = JSON.parse(localStorage.getItem(historyKey) || '[]');
        return Array.isArray(parsed) ? parsed : [];
    } catch {
        return [];
    }
}

function hiddenInput(name, value) {
    const input = document.createElement('input');
    input.type = 'hidden';
    input.name = name;
    input.value = value;
    return input;
}

async function postForm(url, formData) {
    formData.append('_token', csrfToken);
    return fetchJson(url, { method: 'POST', body: formData });
}

async function fetchJson(url, options = {}) {
    const response = await fetch(url, {
        ...options,
        headers: {
            Accept: 'application/json',
            'X-Requested-With': 'XMLHttpRequest',
            ...(options.headers || {}),
        },
        cache: 'no-store',
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
        throw new Error(payload.error || payload.message || 'Falha ao comunicar com o dashboard.');
    }
    return payload;
}

createRoot(document.getElementById('root')).render(<App />);
