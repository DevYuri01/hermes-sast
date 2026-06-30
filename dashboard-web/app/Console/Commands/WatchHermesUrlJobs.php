<?php

namespace App\Console\Commands;

use App\Services\HermesCliService;
use App\Services\HermesUrlJobService;
use Illuminate\Console\Command;
use RuntimeException;
use Throwable;

class WatchHermesUrlJobs extends Command
{
    protected $signature = 'hermes:watch-url-jobs {--sleep=2}';

    protected $description = 'Processa continuamente jobs enfileirados de auditoria de URL do Hermes.';

    public function handle(HermesUrlJobService $jobs, HermesCliService $hermes): int
    {
        $sleepSeconds = max(1, (int) $this->option('sleep'));

        while (true) {
            $job = $jobs->claimNextQueued();

            if (!$job) {
                sleep($sleepSeconds);
                continue;
            }

            try {
                $analysis = $hermes->runUrlAudit($job['payload']);
                $jobs->markCompleted($job['id'], $analysis);
            } catch (RuntimeException $error) {
                $jobs->markFailed($job['id'], $error->getMessage());
            } catch (Throwable $error) {
                $jobs->markFailed($job['id'], $error->getMessage());
            }
        }
    }
}
