#!/usr/bin/env php
<?php
/**
 * Splynx Traffic Guard — Bulk Cleanup
 *
 * Scans traffic counters for a date range and removes anomalous entries
 * (bogus data caused by NetFlow v9 accounting bugs).
 *
 * Usage:
 *   php cleanup.php --dry-run --start=2026-05-23          # Preview
 *   php cleanup.php --start=2026-05-23                    # Delete (with confirmation)
 *   php cleanup.php --start=2026-05-01 --end=2026-06-01   # Custom range
 *
 * The main traffic_guard.php handles ongoing detection after this cleanup.
 */

require_once __DIR__ . '/config.php';

$options = getopt('', ['dry-run', 'start:', 'end:']);
$dryRun = isset($options['dry-run']);

$startDate = $options['start'] ?? '2025-05-01';
$endDate = $options['end'] ?? (new DateTime())->format('Y-m-d');

logMsg("=== One-Time Traffic Cleanup ===");
logMsg("Scanning for anomalies from {$startDate} to {$endDate}");
logMsg("Threshold: " . round($anomalyThresholdBytes / 1073741824) . " GB/day");
if ($dryRun) {
    logMsg("MODE: DRY RUN (no deletions)");
} else {
    logMsg("MODE: LIVE — anomalous counters WILL be deleted");
}
logMsg("");

logMsg("Fetching traffic counters from {$startDate} to {$endDate}...");
logMsg("(Using main_attributes BETWEEN filter with pagination)");
logMsg("");

// Query traffic counters filtered by date range
$allCounters = [];
$offset = 0;
$pageSize = 500;

while (true) {
    $params = [
        'main_attributes' => [
            'date' => ['BETWEEN', $startDate, $endDate],
        ],
        'limit' => $pageSize,
        'offset' => $offset,
    ];

    $batch = apiGet('admin/customers/customer-traffic-counter', $params);

    if ($batch === null) {
        logMsg("ERROR: API returned null fetching traffic counters. Offset was {$offset}");
        break;
    }
    if (!is_array($batch) || empty($batch)) break;

    // Duplicate detection: if first record matches previous batch's first record, pagination is broken
    if (!empty($allCounters) && count($batch) > 0) {
        $lastBatchFirst = $allCounters[count($allCounters) - $pageSize] ?? null;
        if ($lastBatchFirst && $batch[0]['service_id'] === $lastBatchFirst['service_id'] 
            && $batch[0]['date'] === $lastBatchFirst['date']) {
            logMsg("WARNING: Pagination appears stuck (duplicate data). Stopping.");
            break;
        }
    }

    $allCounters = array_merge($allCounters, $batch);
    logMsg("  Fetched " . count($allCounters) . " counters so far (offset={$offset})...");
    if (count($batch) < $pageSize) break;
    $offset += $pageSize;
}

logMsg("Total traffic counters in date range: " . count($allCounters));
logMsg("");

$anomalies = [];
$deletedCount = 0;
$errorCount = 0;
$customerNameCache = [];

foreach ($allCounters as $counter) {
    $counterDate = $counter['date'] ?? '';
    if (empty($counterDate)) continue;

    $up = (float)($counter['up'] ?? 0);
    $down = (float)($counter['down'] ?? 0);
    $total = $up + $down;

    if ($total > $anomalyThresholdBytes) {
        $counterId = $counter['id'] ?? null;
        $serviceId = $counter['service_id'] ?? 'unknown';
        $customerId = $counter['customer_id'] ?? null;
        $totalGB = round($total / 1073741824, 2);

        // Resolve customer name (cached)
        $custName = "Customer #{$customerId}";
        if ($customerId && !isset($customerNameCache[$customerId])) {
            $customer = apiGet("admin/customers/customer/{$customerId}");
            if ($customer && isset($customer['name'])) {
                $customerNameCache[$customerId] = $customer['name'];
            } else {
                $customerNameCache[$customerId] = $custName;
            }
        }
        if ($customerId) {
            $custName = $customerNameCache[$customerId];
        }

        logMsg("  ANOMALY: {$custName} (Service #{$serviceId}) — {$counterDate} — {$totalGB} GB");

        $anomalies[] = [
            'counter_id' => $counterId,
            'service_id' => $serviceId,
            'customer_id' => $customerId,
            'customer_name' => $custName,
            'date' => $counterDate,
            'total_gb' => $totalGB,
            'deleted' => false,
        ];
    }
}

$countersChecked = count($allCounters);

logMsg("");
logMsg("=== SCAN RESULTS ===");
logMsg("Counters in date range: {$countersChecked}");
logMsg("Anomalies found: " . count($anomalies));

if (empty($anomalies)) {
    logMsg("Nothing to clean up.");
    exit(0);
}

// Show summary table
logMsg("");
logMsg(str_pad("Customer", 30) . str_pad("Service", 10) . str_pad("Date", 14) . "Total GB");
logMsg(str_repeat("-", 70));
foreach ($anomalies as $a) {
    logMsg(str_pad($a['customer_name'], 30) . str_pad("#{$a['service_id']}", 10) . str_pad($a['date'], 14) . $a['total_gb']);
}
logMsg("");

if ($dryRun) {
    logMsg("DRY RUN complete — no changes made. Run without --dry-run to delete these counters.");
    exit(0);
}

// Interactive confirmation
echo "\n⚠️  About to DELETE " . count($anomalies) . " traffic counter(s) from Splynx.\n";
echo "This cannot be undone. Continue? [y/N]: ";
$confirm = trim(fgets(STDIN));

if (strtolower($confirm) !== 'y') {
    logMsg("Aborted by user.");
    exit(0);
}

// Now perform the deletions
logMsg("Proceeding with deletion...");
foreach ($anomalies as &$a) {
    $svc = $a['service_id'];
    $dt = $a['date'];
    if (!empty($svc) && !empty($dt)) {
        $deleted = apiDelete("admin/customers/customer-traffic-counter/{$svc}--{$dt}");
        if ($deleted) {
            $a['deleted'] = true;
            $deletedCount++;
            logMsg("  Deleted: service #{$svc} on {$dt} ({$a['customer_name']})");
        } else {
            $errorCount++;
            logMsg("  FAILED: service #{$svc} on {$dt} ({$a['customer_name']})");
        }
    }
}
unset($a);

logMsg("");
logMsg("=== DONE ===");
logMsg("Deleted: {$deletedCount}");
logMsg("Failed: {$errorCount}");

// Send Slack summary
sendSlackCleanupSummary($anomalies, false, $deletedCount, $startDate, $endDate);

exit($errorCount > 0 ? 1 : 0);


// ============================================================
// Functions (same API helpers as traffic_guard.php)
// ============================================================

function apiGet(string $endpoint, array $params = [])
{
    global $splynxBaseUrl;

    $url = rtrim($splynxBaseUrl, '/') . '/' . ltrim($endpoint, '/');
    $qs = http_build_query($params);
    if ($qs) $url .= '?' . $qs;

    return apiGetRaw($url);
}

/**
 * Make a GET request to a fully-formed URL.
 */
function apiGetRaw(string $url)
{
    global $apiKey, $apiSecret;

    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HTTPHEADER => [
            'Authorization: Basic ' . base64_encode($apiKey . ':' . $apiSecret),
            'Accept: application/json',
        ],
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_TIMEOUT => 60,
        CURLOPT_CONNECTTIMEOUT => 10,
    ]);

    $response = curl_exec($ch);
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $curlError = curl_error($ch);
    curl_close($ch);

    if ($response === false) {
        logMsg("  API ERROR: cURL error: {$curlError}");
        return null;
    }

    if ($httpCode < 200 || $httpCode >= 300) {
        if ($httpCode === 404) return [];
        logMsg("  API ERROR: HTTP {$httpCode} — " . substr($response, 0, 200));
        return null;
    }

    return json_decode($response, true);
}

function apiDelete(string $endpoint): bool
{
    global $splynxBaseUrl, $apiKey, $apiSecret;

    $url = rtrim($splynxBaseUrl, '/') . '/' . ltrim($endpoint, '/');

    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CUSTOMREQUEST => 'DELETE',
        CURLOPT_HTTPHEADER => [
            'Authorization: Basic ' . base64_encode($apiKey . ':' . $apiSecret),
            'Accept: application/json',
        ],
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_TIMEOUT => 30,
        CURLOPT_CONNECTTIMEOUT => 10,
    ]);

    $response = curl_exec($ch);
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    return ($response !== false && $httpCode >= 200 && $httpCode < 300);
}

function sendSlackCleanupSummary(array $anomalies, bool $dryRun, int $deletedCount, string $startDate, string $endDate): void
{
    global $slackWebhookUrl, $splynxAdminUrl;

    if (empty($slackWebhookUrl)) return;

    $prefix = $dryRun ? ':eyes: *Traffic Guard Cleanup (DRY RUN)*' : ':broom: *Traffic Guard Cleanup Complete*';
    $summary = count($anomalies) . " anomalous counter(s) found ({$startDate} → {$endDate})";
    if (!$dryRun) {
        $summary .= " — {$deletedCount} deleted";
    }

    $lines = ["{$prefix}\n{$summary}\n"];

    // Group by customer for cleaner output
    $grouped = [];
    foreach ($anomalies as $a) {
        $key = $a['customer_id'];
        if (!isset($grouped[$key])) {
            $grouped[$key] = ['name' => $a['customer_name'], 'entries' => []];
        }
        $grouped[$key]['entries'][] = $a;
    }

    foreach ($grouped as $custId => $group) {
        $url = rtrim($splynxAdminUrl, '/') . "/admin/customers/view/{$custId}?tab=internet";
        $dates = array_column($group['entries'], 'date');
        $totalGB = array_sum(array_column($group['entries'], 'total_gb'));
        $lines[] = "• <{$url}|{$group['name']}> — " . count($group['entries']) . " bad day(s), {$totalGB} GB bogus total (" . implode(', ', $dates) . ")";
    }

    $text = implode("\n", $lines);

    $payload = [
        'text' => strip_tags("Traffic Guard Cleanup: {$summary}"),
        'blocks' => [
            ['type' => 'section', 'text' => ['type' => 'mrkdwn', 'text' => $text]],
        ],
    ];

    $ch = curl_init($slackWebhookUrl);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => json_encode($payload),
        CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
        CURLOPT_TIMEOUT => 10,
    ]);
    curl_exec($ch);
    curl_close($ch);
}

function logMsg(string $msg): void
{
    global $logFile;
    $line = '[' . date('Y-m-d H:i:s') . '] ' . $msg . "\n";
    echo $line;
    if (!empty($logFile)) {
        file_put_contents($logFile, $line, FILE_APPEND);
    }
}
