<?php

use App\Http\Controllers\HermesDashboardController;
use Illuminate\Support\Facades\Route;

Route::get('/', [HermesDashboardController::class, 'index'])->name('dashboard');
Route::get('/jobs/url/{jobId}', [HermesDashboardController::class, 'urlJobStatus'])->name('dashboard.jobs.url');
Route::get('/api/dashboard/bootstrap', [HermesDashboardController::class, 'apiBootstrap'])->name('dashboard.api.bootstrap');
Route::post('/api/dashboard/analyze/code', [HermesDashboardController::class, 'apiAnalyzeCode'])->name('dashboard.api.analyze.code');
Route::post('/api/dashboard/analyze/url', [HermesDashboardController::class, 'apiAnalyzeUrl'])->name('dashboard.api.analyze.url');
Route::post('/api/dashboard/analyze/dependencies', [HermesDashboardController::class, 'apiAnalyzeDependencies'])->name('dashboard.api.analyze.dependencies');
Route::post('/api/dashboard/export', [HermesDashboardController::class, 'apiExport'])->name('dashboard.api.export');
Route::post('/analyze/code', [HermesDashboardController::class, 'analyzeCode'])->name('dashboard.analyze.code');
Route::post('/analyze/url', [HermesDashboardController::class, 'analyzeUrl'])->name('dashboard.analyze.url');
Route::post('/analyze/dependencies', [HermesDashboardController::class, 'analyzeDependencies'])->name('dashboard.analyze.dependencies');
Route::post('/export', [HermesDashboardController::class, 'export'])->name('dashboard.export');
