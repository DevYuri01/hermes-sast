<?php

namespace App\Http\Controllers;

use App\Services\HermesCliService;
use App\Services\HermesUrlJobService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Arr;
use RuntimeException;

class HermesDashboardController extends Controller
{
    public function __construct(
        private HermesCliService $hermes,
        private HermesUrlJobService $urlJobs
    ) {
    }

    public function index(Request $request): Response
    {
        return response()->view('dashboard', [
            'bootstrap' => $this->bootstrapPayload(),
        ]);
    }

    public function apiBootstrap(): JsonResponse
    {
        return response()->json($this->bootstrapPayload());
    }

    public function apiAnalyzeCode(Request $request): JsonResponse
    {
        $this->prepareLongRunningRequest();

        try {
            $analysis = $this->hermes->runCodeScan([
                'source' => $request->input('source', 'sample'),
                'path' => $request->input('path'),
                'sample' => $request->input('sample'),
                'mode' => $request->input('mode', 'deep'),
                'file' => $request->file('file'),
            ]);

            return response()->json($this->analysisPayload($analysis));
        } catch (RuntimeException $error) {
            return response()->json($this->errorPayload($error->getMessage()), 422);
        }
    }

    public function apiAnalyzeUrl(Request $request): JsonResponse
    {
        try {
            $job = $this->urlJobs->create([
                'url' => $request->input('url'),
                'timeout' => $request->input('timeout', 10),
                'max_redirects' => $request->input('max_redirects', 5),
                'max_assets' => $request->input('max_assets', 30),
                'max_response_kb' => $request->input('max_response_kb', 2048),
                'include_third_party_assets' => $request->boolean('include_third_party_assets'),
                'allow_private_network' => $request->boolean('allow_private_network'),
                'expand_public_surface' => $request->boolean('expand_public_surface'),
                'max_public_hosts' => $request->input('max_public_hosts', 20),
            ]);
            $this->urlJobs->dispatch($job['id']);

            return response()->json([
                'job_id' => $job['id'],
                'status' => $job['status'],
                'kind' => 'url',
            ], 202);
        } catch (RuntimeException $error) {
            return response()->json($this->errorPayload($error->getMessage()), 422);
        }
    }

    public function apiAnalyzeDependencies(Request $request): JsonResponse
    {
        $this->prepareLongRunningRequest();

        try {
            $analysis = $this->hermes->runDependencyAudit([
                'path' => $request->input('path'),
                'timeout' => $request->input('timeout', 20),
            ]);

            return response()->json($this->analysisPayload($analysis));
        } catch (RuntimeException $error) {
            return response()->json($this->errorPayload($error->getMessage()), 422);
        }
    }

    public function apiExport(Request $request)
    {
        return $this->export($request);
    }

    public function analyzeCode(Request $request): Response
    {
        $this->prepareLongRunningRequest();

        try {
            $analysis = $this->hermes->runCodeScan([
                'source' => $request->input('source', 'sample'),
                'path' => $request->input('path'),
                'sample' => $request->input('sample'),
                'mode' => $request->input('mode', 'deep'),
                'file' => $request->file('file'),
            ]);

            return response()->view('dashboard', $this->viewData($analysis));
        } catch (RuntimeException $error) {
            return response()->view('dashboard', $this->viewData(null, $error->getMessage()), 422);
        }
    }

    public function analyzeUrl(Request $request)
    {
        try {
            $job = $this->urlJobs->create([
                'url' => $request->input('url'),
                'timeout' => $request->input('timeout', 10),
                'max_redirects' => $request->input('max_redirects', 5),
                'max_assets' => $request->input('max_assets', 30),
                'max_response_kb' => $request->input('max_response_kb', 2048),
                'include_third_party_assets' => $request->boolean('include_third_party_assets'),
                'allow_private_network' => $request->boolean('allow_private_network'),
                'expand_public_surface' => $request->boolean('expand_public_surface'),
                'max_public_hosts' => $request->input('max_public_hosts', 20),
            ]);

            return response()->redirectTo(route('dashboard', ['job' => $job['id']]));
        } catch (RuntimeException $error) {
            return response()->view('dashboard', $this->viewData(null, $error->getMessage()), 422);
        }
    }

    public function urlJobStatus(string $jobId): JsonResponse
    {
        $job = $this->urlJobs->get($jobId);

        if (!$job) {
            return response()->json([
                'status' => 'missing',
                'message' => 'Job não encontrado.',
            ], 404);
        }

        $status = $job['status'];
        if (is_array($job['analysis'] ?? null) && in_array($status, ['queued', 'running'], true)) {
            $status = 'completed';
        }

        $response = [
            'id' => $job['id'],
            'status' => $status,
            'updated_at' => $job['updated_at'] ?? null,
            'has_result' => is_array($job['analysis'] ?? null),
            'error' => $job['error'] ?? null,
        ];

        if (is_array($job['analysis'] ?? null)) {
            $response['analysis'] = $this->analysisPayload($job['analysis']);
        }

        return response()->json($response);
    }

    public function analyzeDependencies(Request $request): Response
    {
        $this->prepareLongRunningRequest();

        try {
            $analysis = $this->hermes->runDependencyAudit([
                'path' => $request->input('path'),
                'timeout' => $request->input('timeout', 20),
            ]);

            return response()->view('dashboard', $this->viewData($analysis));
        } catch (RuntimeException $error) {
            return response()->view('dashboard', $this->viewData(null, $error->getMessage()), 422);
        }
    }

    public function export(Request $request)
    {
        $this->prepareLongRunningRequest(120);

        $context = json_decode((string) $request->input('report_context', '{}'), true);
        $format = (string) $request->input('format', 'json');

        try {
            $export = $this->hermes->export(is_array($context) ? $context : [], $format);
        } catch (RuntimeException $error) {
            return response()->view('dashboard', $this->viewData(null, $error->getMessage()), 422);
        }

        return response()->download($export['path'], $export['name'])->deleteFileAfterSend(true);
    }

    private function prepareLongRunningRequest(int $seconds = 300): void
    {
        @set_time_limit($seconds);
        @ini_set('max_execution_time', (string) $seconds);
    }

    private function viewData(?array $analysis = null, ?string $error = null, ?array $job = null): array
    {
        $report = null;
        $summary = [];
        $findings = [];
        $coverage = [];
        $surface = [];
        $dependencyRows = [];

        if ($analysis) {
            if ($analysis['kind'] === 'dependencies') {
                $report = $analysis['result'];
                $summary = $this->dependencySummary($report);
                $dependencyRows = $this->dependencyRows($report);
            } else {
                $report = $analysis['result'];
                $summary = $this->scanSummary($report, $analysis);
                $findings = Arr::get($report, 'findings', []);
                $coverage = Arr::get($report, 'metadata.owasp_coverage.rows', []);
                $surface = Arr::get($report, 'metadata.url_audit.surface_inventory', []);
            }
        }

        return [
            'projectRoot' => config('hermes.project_root'),
            'sampleTargets' => $this->hermes->sampleTargets(),
            'analysis' => $analysis,
            'report' => $report,
            'summary' => $summary,
            'findings' => $findings,
            'coverage' => $coverage,
            'surface' => $surface,
            'dependencyRows' => $dependencyRows,
            'job' => $job,
            'errorMessage' => $error,
        ];
    }

    private function bootstrapPayload(): array
    {
        return [
            'projectRoot' => config('hermes.project_root'),
            'sampleTargets' => $this->hermes->sampleTargets(),
            'endpoints' => [
                'bootstrap' => route('dashboard.api.bootstrap'),
                'code' => route('dashboard.api.analyze.code'),
                'url' => route('dashboard.api.analyze.url'),
                'dependencies' => route('dashboard.api.analyze.dependencies'),
                'job' => url('/jobs/url'),
                'export' => route('dashboard.api.export'),
            ],
        ];
    }

    private function analysisPayload(array $analysis): array
    {
        $data = $this->viewData($analysis);
        $report = $data['report'] ?? [];

        return [
            'kind' => Arr::get($analysis, 'kind'),
            'title' => Arr::get($analysis, 'title'),
            'target' => Arr::get($analysis, 'target'),
            'context' => Arr::get($analysis, 'context', []),
            'result' => $report,
            'summary' => $data['summary'] ?? [],
            'findings' => $data['findings'] ?? [],
            'coverage' => $data['coverage'] ?? [],
            'surface' => $data['surface'] ?? [],
            'dependencies' => [
                'components' => Arr::get($report, 'components', []),
                'advisories' => $data['dependencyRows'] ?? [],
                'skipped_components' => Arr::get($report, 'skipped_components', []),
            ],
            'exports' => [
                'formats' => Arr::get($analysis, 'kind') === 'dependencies'
                    ? ['json', 'html']
                    : ['json', 'html', 'sarif', 'csv'],
            ],
            'error' => null,
        ];
    }

    private function errorPayload(string $message): array
    {
        return [
            'error' => $message,
        ];
    }

    private function scanSummary(array $report, array $analysis): array
    {
        $metadata = Arr::get($report, 'metadata', []);
        $severity = collect(Arr::get($metadata, 'findings_by_severity', []));
        $precision = Arr::get($metadata, 'precision_summary', []);

        return [
            'analysis_type' => $analysis['title'],
            'target' => $analysis['target'],
            'files' => (int) Arr::get($metadata, 'total_files_scanned', 0),
            'findings' => count(Arr::get($report, 'findings', [])),
            'risk_score' => (int) Arr::get($metadata, 'risk_score', 0),
            'project_score' => (int) Arr::get($metadata, 'project_score', 100),
            'highest_severity' => (string) Arr::get($metadata, 'highest_severity', 'NONE'),
            'validated' => (int) Arr::get($metadata, 'validated_findings_count', 0),
            'likely_true_positive' => (int) Arr::get($precision, 'likely_true_positive', 0),
            'needs_review' => (int) Arr::get($precision, 'needs_review', 0),
            'severity_breakdown' => [
                'CRITICAL' => (int) $severity->get('CRITICAL', 0),
                'HIGH' => (int) $severity->get('HIGH', 0),
                'MEDIUM' => (int) $severity->get('MEDIUM', 0),
                'LOW' => (int) $severity->get('LOW', 0),
            ],
            'top_categories' => Arr::get($metadata, 'top_categories', []),
            'top_types' => Arr::get($metadata, 'top_vulnerability_types', []),
        ];
    }

    private function dependencySummary(array $report): array
    {
        $summary = Arr::get($report, 'summary', []);

        return [
            'analysis_type' => 'Auditoria de dependências',
            'target' => Arr::get($report, 'inventory.manifests.0', 'Projeto selecionado'),
            'components_discovered' => (int) Arr::get($summary, 'components_discovered', 0),
            'components_checked' => (int) Arr::get($summary, 'components_checked', 0),
            'components_affected' => (int) Arr::get($summary, 'components_affected', 0),
            'advisories_found' => (int) Arr::get($summary, 'advisories_found', 0),
            'components_skipped' => (int) Arr::get($summary, 'components_skipped', 0),
        ];
    }

    private function dependencyRows(array $report): array
    {
        $rows = [];

        foreach (Arr::get($report, 'components', []) as $component) {
            foreach (Arr::get($component, 'advisories', []) as $advisory) {
                $rows[] = [
                    'ecosystem' => Arr::get($component, 'ecosystem', ''),
                    'name' => Arr::get($component, 'name', ''),
                    'version' => Arr::get($component, 'version', ''),
                    'severity' => Arr::get($advisory, 'severity', 'UNKNOWN'),
                    'id' => Arr::get($advisory, 'id', ''),
                    'summary' => Arr::get($advisory, 'summary', ''),
                    'url' => Arr::get($advisory, 'url', '#'),
                ];
            }
        }

        return $rows;
    }
}
