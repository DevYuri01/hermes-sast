<?php

namespace App\Console\Commands;

use App\Services\HermesCliService;
use App\Services\HermesUrlJobService;
use Illuminate\Console\Command;
use RuntimeException;
use Throwable;

class RunHermesUrlJob extends Command
{
    protected $signature = 'hermes:run-url-job {jobId}';

    protected $description = 'Executa em segundo plano um job de auditoria de URL do Hermes.';

    public function handle(HermesUrlJobService $jobs, HermesCliService $hermes): int
    {
        $jobId = (string) $this->argument('jobId');

        try {
            $job = $jobs->markRunning($jobId);
            $analysis = $hermes->runUrlAudit($job['payload']);
            $jobs->markCompleted($jobId, $analysis);

            return self::SUCCESS;
        } catch (RuntimeException $error) {
            $jobs->markFailed($jobId, $error->getMessage());

            return self::FAILURE;
        } catch (Throwable $error) {
            $jobs->markFailed($jobId, $error->getMessage());

            return self::FAILURE;
        }
    }
}
