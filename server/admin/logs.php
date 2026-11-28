<?php
require_once __DIR__ . '/../includes/auth.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/helpers.php';

$filterExitPoint = $_GET['exit_point_type'] ?? '';
$filterAction = $_GET['action_taken'] ?? '';
$filterHostname = trim($_GET['hostname'] ?? '');

$where = [];
$params = [];

if ($filterExitPoint !== '') { $where[] = 'l.exit_point_type = ?'; $params[] = $filterExitPoint; }
if ($filterAction !== '')    { $where[] = 'l.action_taken = ?';    $params[] = $filterAction; }
if ($filterHostname !== '')  { $where[] = 'd.hostname LIKE ?';     $params[] = '%' . $filterHostname . '%'; }

$whereSql = $where ? ('WHERE ' . implode(' AND ', $where)) : '';

$stmt = $pdo->prepare("
    SELECT l.*, d.hostname, d.username AS device_username
    FROM logs l
    JOIN devices d ON l.device_id = d.id
    $whereSql
    ORDER BY l.occurred_at DESC
    LIMIT 200
");
$stmt->execute($params);
$logs = $stmt->fetchAll();

// Resolve stored rule IDs to their names in one query; retain ID as fallback for deleted rules.
$ruleNames = $pdo->query("SELECT id, rule_name FROM content_rules")->fetchAll(PDO::FETCH_KEY_PAIR);
function matched_rule_names(?string $ids, array $ruleNames): string {
    if ($ids === null || trim($ids) === '') return '-';
    $names = [];
    foreach (explode(',', $ids) as $rawId) {
        $rawId = trim($rawId);
        if ($rawId === '' || !ctype_digit($rawId)) continue;
        $id = (int)$rawId;
        if ($id <= 0) continue;
        $names[] = $ruleNames[$id] ?? ('#' . $id);
    }
    return $names ? implode(', ', $names) : '-';
}

$pageTitle = 'Logs';
$activeMenu = 'logs';
require __DIR__ . '/../includes/layout_header.php';
?>

<div class="card">
    <h2>Bo loc</h2>
    <form method="GET" style="display:flex; gap:12px; align-items:end; flex-wrap:wrap;">
        <div class="form-group" style="margin-bottom:0;">
            <label>Exit Point</label>
            <select name="exit_point_type">
    <option value="">-- Tất cả Exit Point --</option>
    <option value="USB"               <?= $filterExitPoint === 'USB' ? 'selected' : '' ?>>USB / Removable Media</option>
    <option value="CLIPBOARD"         <?= $filterExitPoint === 'CLIPBOARD' ? 'selected' : '' ?>>Clipboard</option>
    <option value="SCREEN_CAPTURE"    <?= $filterExitPoint === 'SCREEN_CAPTURE' ? 'selected' : '' ?>>Screen Capture</option>
    <option value="BROWSER_CHROME"    <?= $filterExitPoint === 'BROWSER_CHROME' ? 'selected' : '' ?>>Google Chrome</option>
    <option value="BROWSER_EDGE"      <?= $filterExitPoint === 'BROWSER_EDGE' ? 'selected' : '' ?>>Microsoft Edge</option>
    <option value="BROWSER_FIREFOX"   <?= $filterExitPoint === 'BROWSER_FIREFOX' ? 'selected' : '' ?>>Mozilla Firefox</option>
    <option value="CLIENT_CURL"       <?= $filterExitPoint === 'CLIENT_CURL' ? 'selected' : '' ?>>CLI - cURL (curl.exe)</option>
    <option value="NETWORK_WEB"       <?= $filterExitPoint === 'NETWORK_WEB' ? 'selected' : '' ?>>Network - Web/Cloud</option>
    <option value="NETWORK_SCP_SFTP"  <?= $filterExitPoint === 'NETWORK_SCP_SFTP' ? 'selected' : '' ?>>Network - SCP/SFTP</option>
    <option value="NETWORK_FTP"       <?= $filterExitPoint === 'NETWORK_FTP' ? 'selected' : '' ?>>Network - FTP</option>
    <option value="RDP"               <?= $filterExitPoint === 'RDP' ? 'selected' : '' ?>>Remote Desktop (RDP)</option>
    <option value="EMAIL_CLIENT"      <?= $filterExitPoint === 'EMAIL_CLIENT' ? 'selected' : '' ?>>E-mail Client</option>
    <option value="CLOUD_SYNC_FOLDER" <?= $filterExitPoint === 'CLOUD_SYNC_FOLDER' ? 'selected' : '' ?>>Cloud Sync Folder</option>
</select>
        </div>
        <div class="form-group" style="margin-bottom:0;">
            <label>Hanh dong</label>
            <select name="action_taken">
                <option value="">-- Tat ca --</option>
                <?php foreach (['ALLOWED','LOGGED','BLOCKED_DELETE','BLOCKED_FIREWALL','BLOCKED_KILL','BLOCKED_PROXY','BLOCKED_BROWSER','BLOCKED_TRANSFER'] as $a): ?>
                    <option value="<?= $a ?>" <?= $filterAction === $a ? 'selected' : '' ?>><?= $a ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="form-group" style="margin-bottom:0;">
            <label>Hostname</label>
            <input type="text" name="hostname" value="<?= h($filterHostname) ?>">
        </div>
        <button type="submit" class="btn btn-primary">Loc</button>
        <a href="logs.php" class="btn btn-secondary">Xoa loc</a>
    </form>
</div>

<div class="card">
    <h2>Ket qua (<?= count($logs) ?> ban ghi, toi da 200)</h2>
    <table>
        <thead>
        <tr>
            <th>Thoi gian</th><th>May</th><th>Exit Point</th><th>Hanh dong</th>
            <th>File</th><th>Rule khop</th><th>Muc do</th><th>Dich den</th><th>Tien trinh</th>
        </tr>
        </thead>
        <tbody>
        <?php if (empty($logs)): ?>
            <tr><td colspan="9">Khong co ban ghi nao khop bo loc.</td></tr>
        <?php endif; ?>
        <?php foreach ($logs as $l): ?>
            <tr>
                <td><?= h(format_log_datetime($l['occurred_at'])) ?></td>
                <td><?= h($l['hostname']) ?> <?= ($l['username'] ?: $l['device_username']) ? '('.h($l['username'] ?: $l['device_username']).')' : '' ?></td>
                <td><?= h($l['exit_point_type']) ?></td>
                <td><?= h($l['action_taken']) ?></td>
                <td style="max-width:200px; word-break:break-all; font-size:12px;"><?= h($l['file_path'] ?? '-') ?></td>
                <td style="font-size:12px;"><?= h(matched_rule_names($l['matched_rule_ids'] ?? null, $ruleNames)) ?></td>
                <td><?php if ($l['confidence_score']): ?>
                    <span class="badge <?= severity_badge_class($l['confidence_score']) ?>"><?= h($l['confidence_score']) ?></span>
                <?php else: ?>-<?php endif; ?></td>
                <td style="font-size:12px;"><?= h($l['destination_value'] ?? '-') ?></td>
                <td style="font-size:12px;"><?= h($l['process_name'] ?? '-') ?></td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
</div>

<?php require __DIR__ . '/../includes/layout_footer.php'; ?>