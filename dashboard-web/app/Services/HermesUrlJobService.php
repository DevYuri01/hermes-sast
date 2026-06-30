<?php

namespace App\Services;

use Illuminate\Support\Arr;
use Illuminate\Support\Str;
use RuntimeException;
use Symfony\Component\Process\Process;

class HermesUrlJobService
{
    public function create(array $payload): array
    {
        $job = [
            'id' => (string) Str::uuid(),
            'kind' => 'url',
            'status' => 'queued',
            'payload' => [
                'url' => trim((string) Arr::get($payload, 'url', '')),
                'timeout' => (int) Arr::get($payload, 'timeout', 10),
                'max_redirects' => (int) Arr::get($payload, 'max_redirects', 5),
                'max_assets' => (int) Arr::get($payload, 'max_assets', 30),
                'max_response_kb' => (int) Arr::get($payload, 'max_response_kb', 2048),
                'include_third_party_assets' => (bool) Arr::get($payload, 'include_third_party_assets', false),
                'allow_private_network' => (bool) Arr::get($payload, 'allow_private_network', false),
                'expand_public_surface' => (bool) Arr::get($payload, 'expand_public_surface', false),
                'max_public_hosts' => (int) Arr::get($payload, 'max_public_hosts', 20),
            ],
            'analysis' => null,
            'error' => null,
            'created_at' => now()->toIso8601String(),
            'updated_at' => now()->toIso8601String(),
        ];

        if ($job['payload']['url'] === '') {
            throw new RuntimeException('Informe uma URL HTTP(S) para iniciar a auditoria.');
        }

        $this->write($job);

        return $job;
    }

    public function get(string $jobId): ?array
    {
        $path = $this->path($jobId);
        if (!is_file($path)) {
            return null;
        }

        $payload = json_decode((string) file_get_contents($path), true);

        return is_array($payload) ? $payload : null;
    }

    public function claimNextQueued(): ?array
    {
        foreach ($this->jobFiles() as $path) {
            $jobId = pathinfo($path, PATHINFO_FILENAME);
            $job = $this->get($jobId);

            if (($job['status'] ?? null) !== 'queued') {
                continue;
            }

            return $this->markRunning($jobId);
        }

        return null;
    }

    public function dispatch(string $jobId): void
    {
        $php = (string) config('hermes.php_path');
        $command = [
            'powershell',
            '-NoProfile',
            '-ExecutionPolicy',
            'Bypass',
            '-Command',
            '$php = ' . "'" . str_replace("'", "''", $php) . "'; " .
            'Start-Process -FilePath $php -ArgumentList @(' .
            "'artisan','hermes:run-url-job','" . str_replace("'", "''", $jobId) . "'" .
            ') -WorkingDirectory ' . "'" . str_replace("'", "''", base_path()) . "'" . ' -WindowStyle Hidden',
        ];

        (new Process($command, base_path()))->run();
    }

    public function markRunning(string $jobId): array
    {
        $job = $this->requireJob($jobId);
        $job['status'] = 'running';
        $job['updated_at'] = now()->toIso8601String();
        $this->write($job);

        return $job;
    }

    public function markCompleted(string $jobId, array $analysis): void
    {
        $job = $this->requireJob($jobId);
        $job['status'] = 'completed';
        $job['analysis'] = $analysis;
        $job['error'] = null;
        $job['updated_at'] = now()->toIso8601String();
        $this->write($job);
    }

    public function markFailed(string $jobId, string $error): void
    {
        $job = $this->requireJob($jobId);
        $job['status'] = 'failed';
        $job['error'] = $error;
        $job['updated_at'] = now()->toIso8601String();
        $this->write($job);
    }

    private function requireJob(string $jobId): array
    {
        $job = $this->get($jobId);
        if (!$job) {
            throw new RuntimeException('Job de URL não encontrado.');
        }

        return $job;
    }

    private function write(array $job): void
    {
        $directory = $this->directory();
        if (!is_dir($directory)) {
            mkdir($directory, 0777, true);
        }

        file_put_contents(
            $this->path($job['id']),
            json_encode($job, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)
        );
    }

    private function directory(): string
    {
        return storage_path('app/hermes-jobs');
    }

    private function jobFiles(): array
    {
        $files = glob($this->directory() . DIRECTORY_SEPARATOR . '*.json') ?: [];
        sort($files);

        return $files;
    }

    private function path(string $jobId): string
    {
        return $this->directory() . DIRECTORY_SEPARATOR . $jobId . '.json';
    }
}
