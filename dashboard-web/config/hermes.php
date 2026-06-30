<?php

$projectRoot = dirname(dirname(__DIR__));

return [
    'project_root' => env('HERMES_PROJECT_ROOT', $projectRoot),
    'php_path' => env('HERMES_PHP_PATH', PHP_BINARY),
    'python_path' => env(
        'HERMES_PYTHON_PATH',
        'C:\\Users\\yurih\\AppData\\Local\\Python\\pythoncore-3.14-64\\python.exe'
    ),
    'cli_script' => env('HERMES_CLI_SCRIPT', $projectRoot . DIRECTORY_SEPARATOR . 'hermes_cli.py'),
    'uploads_disk_path' => storage_path('app/hermes-uploads'),
    'exports_disk_path' => storage_path('app/hermes-exports'),
    'samples' => [
        'API vulnerável' => $projectRoot . DIRECTORY_SEPARATOR . 'samples' . DIRECTORY_SEPARATOR . 'vulnerable_api.py',
        'Frontend AI' => $projectRoot . DIRECTORY_SEPARATOR . 'samples' . DIRECTORY_SEPARATOR . 'vulnerable_frontend_ai.html',
        'LLM app' => $projectRoot . DIRECTORY_SEPARATOR . 'samples' . DIRECTORY_SEPARATOR . 'vulnerable_llm_app.py',
        'Página HTML' => $projectRoot . DIRECTORY_SEPARATOR . 'samples' . DIRECTORY_SEPARATOR . 'vulnerable_page.html',
        'Script JS' => $projectRoot . DIRECTORY_SEPARATOR . 'samples' . DIRECTORY_SEPARATOR . 'vulnerable_script.js',
        'Data Flow Python' => $projectRoot . DIRECTORY_SEPARATOR . 'samples' . DIRECTORY_SEPARATOR . 'data_flow_vulnerable.py',
        'Threat Model App' => $projectRoot . DIRECTORY_SEPARATOR . 'samples' . DIRECTORY_SEPARATOR . 'threat_model_app.py',
        'Diff local' => $projectRoot . DIRECTORY_SEPARATOR . 'samples' . DIRECTORY_SEPARATOR . 'sample.diff',
        'Dependências Python' => $projectRoot . DIRECTORY_SEPARATOR . 'samples' . DIRECTORY_SEPARATOR . 'dependency_examples' . DIRECTORY_SEPARATOR . 'requirements.txt',
        'Dependências JS' => $projectRoot . DIRECTORY_SEPARATOR . 'samples' . DIRECTORY_SEPARATOR . 'dependency_examples' . DIRECTORY_SEPARATOR . 'package.json',
        'Diretório samples' => $projectRoot . DIRECTORY_SEPARATOR . 'samples',
    ],
];
