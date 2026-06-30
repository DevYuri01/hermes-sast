<?php

namespace App\Services;

use Illuminate\Http\UploadedFile;
use Illuminate\Support\Arr;
use Illuminate\Support\Str;
use RuntimeException;
use Symfony\Component\Process\Process;

class HermesCliService
{
    public function sampleTargets(): array
    {
        return config('hermes.samples', []);
    }

    public function runCodeScan(array $payload): array
    {
        $target = $this->resolveCodeTarget($payload);
        $mode = Arr::get($payload, 'mode', 'deep');

        $result = $this->runJsonCommand([
            'scan',
            $target['path'],
            '--mode',
            $mode,
            '--format',
            'json',
        ]);

        return [
            'kind' => 'code',
            'title' => 'Análise de código',
            'target' => $target['label'],
            'context' => [
                'kind' => 'code',
                'mode' => $mode,
                'target_path' => $target['path'],
                'target_label' => $target['label'],
            ],
            'result' => $result,
        ];
    }

    public function runUrlAudit(array $payload): array
    {
        $url = trim((string) Arr::get($payload, 'url', ''));
        if ($url === '') {
            throw new RuntimeException('Informe uma URL HTTP(S) para iniciar a auditoria.');
        }

        $command = [
            'url',
            $url,
            '--format',
            'json',
            '--timeout',
            (string) Arr::get($payload, 'timeout', 10),
            '--max-redirects',
            (string) Arr::get($payload, 'max_redirects', 5),
            '--max-assets',
            (string) Arr::get($payload, 'max_assets', 30),
            '--max-response-kb',
            (string) Arr::get($payload, 'max_response_kb', 2048),
        ];

        if (Arr::get($payload, 'include_third_party_assets')) {
            $command[] = '--include-third-party-assets';
        }
        if (Arr::get($payload, 'allow_private_network')) {
            $command[] = '--allow-private-network';
        }
        if (Arr::get($payload, 'expand_public_surface')) {
            $command[] = '--expand-public-surface';
            $command[] = '--max-public-hosts';
            $command[] = (string) Arr::get($payload, 'max_public_hosts', 20);
        }

        $result = $this->runJsonCommand($command);

        return [
            'kind' => 'url',
            'title' => 'Auditoria de URL',
            'target' => $url,
            'context' => [
                'kind' => 'url',
                'url' => $url,
                'options' => [
                    'timeout' => (int) Arr::get($payload, 'timeout', 10),
                    'max_redirects' => (int) Arr::get($payload, 'max_redirects', 5),
                    'max_assets' => (int) Arr::get($payload, 'max_assets', 30),
                    'max_response_kb' => (int) Arr::get($payload, 'max_response_kb', 2048),
                    'include_third_party_assets' => (bool) Arr::get($payload, 'include_third_party_assets', false),
                    'allow_private_network' => (bool) Arr::get($payload, 'allow_private_network', false),
                    'expand_public_surface' => (bool) Arr::get($payload, 'expand_public_surface', false),
                    'max_public_hosts' => (int) Arr::get($payload, 'max_public_hosts', 20),
                ],
            ],
            'result' => $result,
        ];
    }

    public function runDependencyAudit(array $payload): array
    {
        $target = $this->resolveDependencyTarget($payload);
        $timeout = (int) Arr::get($payload, 'timeout', 20);
        $jsonPath = $this->makeExportPath('json');

        $this->runCommand([
            'deps',
            'audit',
            $target['path'],
            '--format',
            'json',
            '--output',
            $jsonPath,
            '--timeout',
            (string) $timeout,
        ], 600);

        $content = @file_get_contents($jsonPath);
        if ($content === false) {
            throw new RuntimeException('Não foi possível ler o resultado da auditoria de dependências.');
        }

        $result = json_decode($content, true);
        if (!is_array($result)) {
            throw new RuntimeException('A auditoria de dependências retornou um JSON inválido.');
        }

        return [
            'kind' => 'dependencies',
            'title' => 'Auditoria de dependências',
            'target' => $target['label'],
            'context' => [
                'kind' => 'dependencies',
                'target_path' => $target['path'],
                'target_label' => $target['label'],
                'timeout' => $timeout,
            ],
            'result' => $result,
        ];
    }

    public function export(array $context, string $format): array
    {
        $format = strtolower($format);
        $path = $this->makeExportPath($format);

        switch (Arr::get($context, 'kind')) {
            case 'code':
                $command = [
                    'scan',
                    Arr::get($context, 'target_path'),
                    '--mode',
                    Arr::get($context, 'mode', 'deep'),
                    '--format',
                    $format,
                    '--output',
                    $path,
                ];
                break;
            case 'url':
                $options = Arr::get($context, 'options', []);
                $command = [
                    'url',
                    Arr::get($context, 'url'),
                    '--format',
                    $format,
                    '--output',
                    $path,
                    '--timeout',
                    (string) Arr::get($options, 'timeout', 10),
                    '--max-redirects',
                    (string) Arr::get($options, 'max_redirects', 5),
                    '--max-assets',
                    (string) Arr::get($options, 'max_assets', 30),
                    '--max-response-kb',
                    (string) Arr::get($options, 'max_response_kb', 2048),
                ];
                if (Arr::get($options, 'include_third_party_assets')) {
                    $command[] = '--include-third-party-assets';
                }
                if (Arr::get($options, 'allow_private_network')) {
                    $command[] = '--allow-private-network';
                }
                if (Arr::get($options, 'expand_public_surface')) {
                    $command[] = '--expand-public-surface';
                    $command[] = '--max-public-hosts';
                    $command[] = (string) Arr::get($options, 'max_public_hosts', 20);
                }
                break;
            case 'dependencies':
                $command = [
                    'deps',
                    'audit',
                    Arr::get($context, 'target_path'),
                    '--format',
                    in_array($format, ['json', 'html'], true) ? $format : 'html',
                    '--output',
                    $path,
                    '--timeout',
                    (string) Arr::get($context, 'timeout', 20),
                ];
                break;
            default:
                throw new RuntimeException('Contexto de exportação inválido.');
        }

        $this->runCommand($command, 600);

        if (!file_exists($path)) {
            throw new RuntimeException('O Hermes não gerou o arquivo de exportação esperado.');
        }

        return [
            'path' => $path,
            'name' => basename($path),
        ];
    }

    private function resolveCodeTarget(array $payload): array
    {
        $source = Arr::get($payload, 'source', 'sample');

        if ($source === 'upload') {
            /** @var UploadedFile|null $file */
            $file = Arr::get($payload, 'file');
            if (!$file instanceof UploadedFile) {
                throw new RuntimeException('Selecione um arquivo para analisar.');
            }
            $directory = config('hermes.uploads_disk_path');
            if (!is_dir($directory)) {
                mkdir($directory, 0777, true);
            }
            $name = Str::uuid()->toString() . '_' . preg_replace('/[^A-Za-z0-9._-]+/', '_', $file->getClientOriginalName());
            $file->move($directory, $name);
            $path = $directory . DIRECTORY_SEPARATOR . $name;

            return [
                'path' => $path,
                'label' => $file->getClientOriginalName(),
            ];
        }

        if ($source === 'path') {
            $path = trim((string) Arr::get($payload, 'path', ''));
            if ($path === '' || !file_exists($path)) {
                throw new RuntimeException('Informe um caminho válido para arquivo, pasta ou diff.');
            }
            return [
                'path' => $path,
                'label' => $path,
            ];
        }

        $sample = (string) Arr::get($payload, 'sample', '');
        $samples = $this->sampleTargets();
        $path = $samples[$sample] ?? null;
        if (!$path || !file_exists($path)) {
            throw new RuntimeException('Selecione uma amostra válida.');
        }

        return [
            'path' => $path,
            'label' => $sample,
        ];
    }

    private function resolveDependencyTarget(array $payload): array
    {
        $path = trim((string) Arr::get($payload, 'path', ''));
        if ($path === '' || !file_exists($path)) {
            throw new RuntimeException('Informe um diretório ou manifest válido para dependências.');
        }

        return [
            'path' => $path,
            'label' => $path,
        ];
    }

    private function runJsonCommand(array $arguments, int $timeout = 300): array
    {
        $process = $this->runCommand($arguments, $timeout);
        $output = trim($process->getOutput());
        $output = preg_replace('/^\xEF\xBB\xBF/', '', $output ?? '');
        $payload = json_decode($output, true);

        if (!is_array($payload)) {
            throw new RuntimeException('O Hermes retornou uma resposta inválida para o dashboard.');
        }

        return $payload;
    }

    private function runCommand(array $arguments, int $timeout = 300): Process
    {
        $command = array_merge(
            [
                config('hermes.python_path'),
                config('hermes.cli_script'),
            ],
            $arguments
        );

        $process = new Process($command, config('hermes.project_root'));
        $process->setTimeout($timeout);
        $process->setEnv(array_merge($this->inheritedEnvironment(), [
            'PYTHONIOENCODING' => 'utf-8',
            'PYTHONUTF8' => '1',
            'HOME' => getenv('HOME') ?: getenv('USERPROFILE') ?: '',
            'USERPROFILE' => getenv('USERPROFILE') ?: '',
            'HOMEDRIVE' => getenv('HOMEDRIVE') ?: '',
            'HOMEPATH' => getenv('HOMEPATH') ?: '',
            'PATH' => getenv('PATH') ?: '',
        ]));
        $process->run();

        if (!$process->isSuccessful()) {
            $error = trim($process->getErrorOutput() ?: $process->getOutput());
            throw new RuntimeException($error !== '' ? $error : 'Falha ao executar o Hermes.');
        }

        return $process;
    }

    private function makeExportPath(string $format): string
    {
        $directory = config('hermes.exports_disk_path');
        if (!is_dir($directory)) {
            mkdir($directory, 0777, true);
        }

        return $directory . DIRECTORY_SEPARATOR . 'hermes_' . Str::uuid()->toString() . '.' . $format;
    }

    private function inheritedEnvironment(): array
    {
        $environment = getenv();

        if (!is_array($environment)) {
            $environment = [];
        }

        return $environment;
    }
}
