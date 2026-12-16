<?php
require_once __DIR__ . '/../includes/auth.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/helpers.php';

$pdo->exec("UPDATE devices SET status = 'OFFLINE' WHERE last_seen < (NOW() - INTERVAL 5 MINUTE)");

$totalDevices    = $pdo->query("SELECT COUNT(*) FROM devices")->fetchColumn();
$onlineDevices   = $pdo->query("SELECT COUNT(*) FROM devices WHERE status = 'ONLINE'")->fetchColumn();
$unassignedCount = $pdo->query("SELECT COUNT(*) FROM devices WHERE group_id IS NULL")->fetchColumn();

// Logs are stored in UTC; use one rolling window for all three dashboard summaries.
// Include events through the current second (DATETIME has second precision).
$windowEnd = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->modify('+1 second');
$windowStart = $windowEnd->modify('-24 hours');
$startUtc = $windowStart->format('Y-m-d H:i:s');
$endUtc = $windowEnd->format('Y-m-d H:i:s');
$displayZone = new DateTimeZone('Asia/Ho_Chi_Minh');

// Preserve the existing "today" metric, using Vietnam midnight against UTC logs.
$todayStart = $windowEnd->modify('-1 second')->setTimezone($displayZone)->setTime(0, 0);
$tomorrowStart = $todayStart->modify('+1 day');
$stmt = $pdo->prepare("SELECT COUNT(*) FROM logs WHERE occurred_at >= ? AND occurred_at < ?");
$stmt->execute([
    $todayStart->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s'),
    $tomorrowStart->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s'),
]);
$logsToday = (int)$stmt->fetchColumn();

$stmt = $pdo->prepare("
    SELECT TIMESTAMPDIFF(HOUR, ?, l.occurred_at) AS hour_index,
           l.device_id, d.hostname, l.exit_point_type, COUNT(*) AS cnt
    FROM logs l
    JOIN devices d ON l.device_id = d.id
    WHERE l.occurred_at >= ? AND l.occurred_at < ?
    GROUP BY hour_index, l.device_id, d.hostname, l.exit_point_type
");
$stmt->execute([$startUtc, $startUtc, $endUtc]);
$hourCounts = array_fill(0, 24, 0);
$deviceCounts = [];
$exitPointCounts = [];
$logs24h = 0;
foreach ($stmt as $row) {
    $count = (int)$row['cnt'];
    $hourCounts[(int)$row['hour_index']] += $count;
    $id = (int)$row['device_id'];
    if (!isset($deviceCounts[$id])) {
        $deviceCounts[$id] = ['hostname' => $row['hostname'], 'cnt' => 0];
    }
    $deviceCounts[$id]['cnt'] += $count;
    $exitPoint = $row['exit_point_type'];
    $exitPointCounts[$exitPoint] = ($exitPointCounts[$exitPoint] ?? 0) + $count;
    $logs24h += $count;
}
uasort($deviceCounts, static function ($a, $b) {
    return ($b['cnt'] <=> $a['cnt']) ?: strcasecmp($a['hostname'], $b['hostname']);
});

// Round the scale up to an integer multiple of four for evenly spaced axis ticks.
$chartMax = max(4, (int)ceil(max($hourCounts) / 4) * 4);
$pieSegments = [];
$deviceLegend = [];
$runningCount = 0;
$palette = ['#2563eb', '#0d9488', '#f59e0b', '#7c3aed', '#e11d48', '#0284c7', '#65a30d', '#ea580c'];
foreach ($deviceCounts as $device) {
    $index = count($deviceLegend);
    $color = $palette[$index] ?? ('hsl(' . (($index * 137) % 360) . ', 62%, 43%)');
    $start = number_format(100 * $runningCount / $logs24h, 6, '.', '');
    $runningCount += $device['cnt'];
    $end = number_format(100 * $runningCount / $logs24h, 6, '.', '');
    $pieSegments[] = "$color $start% $end%";
    $deviceLegend[] = [
        'hostname' => $device['hostname'],
        'cnt' => $device['cnt'],
        'percent' => 100 * $device['cnt'] / $logs24h,
        'color' => $color,
    ];
}
$pieBackground = $pieSegments ? 'conic-gradient(' . implode(', ', $pieSegments) . ')' : '#e4e7eb';

$recentLogs = $pdo->query("
    SELECT l.*, d.hostname, d.username
    FROM logs l
    JOIN devices d ON l.device_id = d.id
    ORDER BY l.occurred_at DESC
    LIMIT 10
")->fetchAll();

$allTimeExitPoints = $pdo->query("
    SELECT exit_point_type, COUNT(*) AS cnt FROM logs GROUP BY exit_point_type ORDER BY cnt DESC
")->fetchAll();

$pageTitle = 'Dashboard';
$activeMenu = 'dashboard';
require __DIR__ . '/../includes/layout_header.php';
?>

<div class="stats-grid dashboard-stats">
    <div class="stat-card">
        <div class="value"><?= (int)$totalDevices ?></div>
        <div class="label">Tổng số thiết bị</div>
    </div>
    <div class="stat-card">
        <div class="value"><?= (int)$onlineDevices ?></div>
        <div class="label">Thiết bị Online</div>
    </div>
    <div class="stat-card">
        <div class="value"><?= (int)$unassignedCount ?></div>
        <div class="label">Chưa gán Group</div>
    </div>
    <div class="stat-card">
        <div class="value"><?= $logsToday ?></div>
        <div class="label">Sự kiện hôm nay</div>
    </div>
    <div class="stat-card">
        <div class="value"><?= $logs24h ?></div>
        <div class="label">Sự kiện 24 giờ qua</div>
    </div>
</div>

<?php if ($unassignedCount > 0): ?>
<div class="card" style="border-left:4px solid #966b00;">
    <p>Có <strong><?= (int)$unassignedCount ?></strong> thiết bị chưa được gán Group.
    <?php if (admin_can('devices', 'view')): ?>
    <a href="devices.php">Vào Devices để xem</a>.
    <?php endif; ?></p>
</div>
<?php endif; ?>

<div class="dashboard-charts">
    <section class="card dashboard-chart-card">
        <h2>Sự kiện trong 24 giờ qua</h2>
        <p class="chart-caption">
            <?= h($windowStart->setTimezone($displayZone)->format('d/m H:i')) ?> —
            <?= h($windowEnd->setTimezone($displayZone)->format('d/m H:i')) ?> (UTC+07)
        </p>
        <?php if ($logs24h === 0): ?>
            <p class="chart-empty">Không có sự kiện trong 24 giờ qua.</p>
        <?php else: ?>
        <div class="event-plot">
            <div class="event-y-axis" aria-hidden="true">
                <?php for ($tick = 4; $tick >= 0; $tick--): ?>
                <span><?= (int)($chartMax * $tick / 4) ?></span>
                <?php endfor; ?>
            </div>
            <div class="event-plot-area">
                <div class="event-bars" aria-label="Số sự kiện theo từng giờ">
                    <?php foreach ($hourCounts as $hour => $count):
                        $hourStart = $windowStart->modify("+$hour hours")->setTimezone($displayZone);
                        $hourEnd = $hourStart->modify('+1 hour');
                        $tooltip = $hourStart->format('d/m H:i') . ' – ' . $hourEnd->format('d/m H:i') . ': ' . $count . ' sự kiện';
                    ?>
                    <div class="event-bar-slot" tabindex="0" aria-label="<?= h($tooltip) ?>">
                        <div class="event-bar" style="height:<?= number_format(100 * $count / $chartMax, 4, '.', '') ?>%"></div>
                        <span class="event-bar-tooltip"><?= h($tooltip) ?></span>
                    </div>
                    <?php endforeach; ?>
                </div>
                <div class="event-x-axis" aria-hidden="true">
                    <?php for ($hour = 0; $hour <= 24; $hour += 4): ?>
                    <span><?= h($windowStart->modify("+$hour hours")->setTimezone($displayZone)->format('H:i')) ?></span>
                    <?php endfor; ?>
                </div>
            </div>
        </div>
        <p class="chart-caption chart-axis-caption">Mỗi cột = 1 giờ • Di chuột hoặc dùng Tab để xem số sự kiện.</p>
        <?php endif; ?>
    </section>

    <section class="card dashboard-chart-card">
        <h2>Tỷ lệ sự kiện theo thiết bị</h2>
        <p class="chart-caption">24 giờ qua · <?= count($deviceLegend) ?> thiết bị phát sinh sự kiện</p>
        <?php if ($logs24h === 0): ?>
            <p class="chart-empty">Chưa có dữ liệu để tính tỷ lệ.</p>
        <?php else: ?>
        <div class="device-chart">
            <div class="device-pie" role="img" aria-label="Biểu đồ tròn tỷ lệ sự kiện, xem số liệu trong chú giải"
                 style="background:<?= h($pieBackground) ?>"></div>
            <ul class="device-legend" aria-label="Số lượng và tỷ lệ sự kiện theo thiết bị">
                <?php foreach ($deviceLegend as $device): ?>
                <li>
                    <span class="device-swatch" style="background:<?= h($device['color']) ?>" aria-hidden="true"></span>
                    <span class="device-name" title="<?= h($device['hostname']) ?>"><?= h($device['hostname']) ?></span>
                    <span class="device-count" title="Số sự kiện"><?= number_format($device['cnt']) ?></span>
                    <strong><?= $device['percent'] < 0.1 ? '&lt;0.1' : number_format($device['percent'], 1, '.', '') ?>%</strong>
                </li>
                <?php endforeach; ?>
            </ul>
        </div>
        <?php endif; ?>
    </section>
</div>

<div class="card">
    <h2>Sự kiện theo Exit Point</h2>
    <table>
        <thead><tr><th>Exit Point</th><th>24 giờ qua</th><th>Tất cả thời gian</th></tr></thead>
        <tbody>
        <?php if (empty($allTimeExitPoints)): ?>
            <tr><td colspan="3">Chưa có dữ liệu.</td></tr>
        <?php endif; ?>
        <?php foreach ($allTimeExitPoints as $row): ?>
            <tr>
                <td><?= h($row['exit_point_type']) ?></td>
                <td><?= $exitPointCounts[$row['exit_point_type']] ?? 0 ?></td>
                <td><?= (int)$row['cnt'] ?></td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
</div>

<div class="card">
    <h2>10 su kien gan nhat</h2>
    <table>
        <thead><tr><th>Thoi gian</th><th>May</th><th>Exit Point</th><th>Hanh dong</th><th>Muc do</th></tr></thead>
        <tbody>
        <?php if (empty($recentLogs)): ?>
            <tr><td colspan="5">Chua co du lieu.</td></tr>
        <?php endif; ?>
        <?php foreach ($recentLogs as $l): ?>
            <tr>
                <td><?= h(format_log_datetime($l['occurred_at'])) ?></td>
                <td><?= h($l['hostname']) ?></td>
                <td><?= h($l['exit_point_type']) ?></td>
                <td><?= h($l['action_taken']) ?></td>
                <td><?php if ($l['confidence_score']): ?>
                    <span class="badge <?= severity_badge_class($l['confidence_score']) ?>"><?= h($l['confidence_score']) ?></span>
                <?php else: ?>-<?php endif; ?></td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
    <?php if (admin_can('logs', 'view')): ?>
    <p style="margin-top:12px"><a href="logs.php">Xem toàn bộ Logs &rarr;</a></p>
    <?php endif; ?>
</div>

<?php require __DIR__ . '/../includes/layout_footer.php'; ?>