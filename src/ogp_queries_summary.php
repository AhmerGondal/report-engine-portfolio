/*
 * NOTE: This file was sanitized on 2025-11-16.
 * Potentially sensitive literals (domains, emails, IPs, and secret-like assignments) were anonymized.
 * See docs/SECURITY.md for details.
 * Original filename: ogp_queries_summary.php
 */
require __DIR__ . '/../scripts/bootstrap_env.php';

<?php
try {
    // --- DB connect ---
    $link = connectDB();

    // --- temp table helpers (defensive) ---
    function dropTemp(mysqli $link, string $name): void {
        if ($name !== '') { @mysqli_query($link, "DROP TABLE IF EXISTS `{$name}`"); }
    }
    function safeCreate(mysqli $link, string $name, string $createSql): void {
        dropTemp($link, $name); // prevent “already exists”
        if (!mysqli_query($link, $createSql)) {
            throw new RuntimeException(mysqli_error($link));
        }
    }

    // --- small helpers for this file ---
    function parseCsvList(string $raw, int $maxLen = 500, int $maxItems = 50): array {
        $raw = trim(substr($raw, 0, $maxLen));
        if ($raw === '') return [];
        $parts = preg_split('/\s*,\s*/', $raw, -1, PREG_SPLIT_NO_EMPTY);
        if (!$parts) return [];
        $seen = []; $out = [];
        foreach ($parts as $p) {
            $p = trim($p);
            if ($p === '' || isset($seen[$p])) continue;
            $seen[$p] = true;
            $out[] = $p;
            if (count($out) >= $maxItems) break;
        }
        return $out;
    }

    /** Prefer GET AsUser/AsRole=I; fallback to session role I */
    function currentInvestorId(mysqli $link): ?string {
        if (!empty($_GET['AsRole']) && strtoupper((string)$_GET['AsRole']) === 'I' && !empty($_GET['AsUser'])) {
            return trim((string)$_GET['AsUser']);
        }
        if (!empty($_SESSION['ogp_role']) && $_SESSION['ogp_role'] === 'I' && !empty($_SESSION['ogp_user'])) {
            return trim((string)$_SESSION['ogp_user']);
        }
        return null;
    }

    // Predeclare table vars for cleanup scope-safety
    $RptMinGauges   = '';
    $RptTankLeases  = '';
    $RptGaugedBbls  = '';
    $RptDispGauges  = '';
    $RptDispTime    = '';
    $RptDispDay     = '';
    $RptMerge       = '';
    $RptPriorGauge  = '';
    $RptProduced    = '';
    $RptCombine     = '';
    $RptReport      = '';
    // EM helpers
    $RptImages      = '';
    $RptOnHand      = '';
    $RptComments    = '';

    // --- context/user ---
    $ogpUserID = $_SESSION['ogp_user'] ?? 'Undefined';

    // --- dates ---
    $year = date('Y'); $month = date('m');
    if (isset($_GET['From'])) {
        $mydate1 = strtotime(date('Y-m-d', strtotime($_GET['From'])));
    } elseif (isset($_GET['GaugeDate'])) {
        $mydate1 = strtotime(date('Y-m-d', strtotime($_GET['GaugeDate'])));
    } else {
        $mydate1 = strtotime('-1 month', strtotime($year . "-" . $month . "-01"));
    }
    if (isset($_GET['Thru'])) {
        $mydate2 = strtotime(date('Y-m-d', strtotime($_GET['Thru'])));
    } elseif (isset($_GET['GaugeDate'])) {
        $mydate2 = strtotime(date('Y-m-d', strtotime($_GET['GaugeDate'])));
    } else {
        $mydate2 = strtotime('-1 day', strtotime('+1 month', $mydate1));
    }
    $mydate31 = strtotime('-31 day', $mydate1);
    $mydate3  = strtotime('-1 day',  $mydate1);

    // --- averages ---
    $datediff = $mydate2 - $mydate1;
    $alldays  = max(1, (int)round($datediff / 86400) + 1);
    $avgmethod = $_GET['AM'] ?? 'DaysOn';

    // --- basic filters ---
    $LeaseID = $_GET['LeaseID'] ?? '';
    $RptTableWhereClause   = '';
    $PriorGaugeWhereClause = '';
    if (($LeaseID !== '~ALL~') && ($LeaseID !== 'Summary') && $LeaseID !== '') {
        $RptTableWhereClause   = " AND (g.LeaseID = " . GetSQLValueString($link, $LeaseID, "text") . ") ";
        $PriorGaugeWhereClause = " AND (x.LeaseID = " . GetSQLValueString($link, $LeaseID, "text") . ") ";
    }

    // earliest prior gauge
    $RptMinGauges = "0MG" . time() . $ogpUserID;
    $sql = sprintf(
        "CREATE TABLE %s AS (
           SELECT x.LeaseID, x.TankID, MIN(x.GaugeDate) AS MinDate
           FROM dailygauges x
           WHERE x.GaugeType = 'G'
             AND x.GaugeDate BETWEEN %s AND %s
             %s
           GROUP BY x.LeaseID, x.TankID
        )",
        $RptMinGauges,
        GetSQLValueString($link, date('Y-m-d', $mydate3), "date"),
        GetSQLValueString($link, date('Y-m-d', $mydate2), "date"),
        $PriorGaugeWhereClause
    );
    safeCreate($link, $RptMinGauges, $sql);

    $query_PriorGauges = sprintf(
        "SELECT MIN((SELECT y.GaugeDate FROM dailygauges y
                     WHERE y.LeaseID = x.LeaseID AND y.TankID = x.TankID
                       AND y.GaugeDate < x.MinDate
                     ORDER BY y.LeaseID, y.GaugeDate DESC LIMIT 1)) AS MinPriorGaugeDate
         FROM %s x",
        $RptMinGauges
    );
    $rsPG = mysqli_query($link, $query_PriorGauges) or die(mysqli_error($link));
    $rowPG = mysqli_fetch_assoc($rsPG);
    if (!empty($rowPG['MinPriorGaugeDate'])) { $mydate3 = strtotime($rowPG['MinPriorGaugeDate']); }
    if ($mydate3 < $mydate31) { $mydate3 = $mydate31; }

    // expand window filter
    $RptTableWhereClause .= " AND (g.GaugeDate BETWEEN "
        . GetSQLValueString($link, date('Y-m-d', $mydate3), "date")
        . " AND "
        . GetSQLValueString($link, date('Y-m-d', $mydate2), "date")
        . ")";

    // legacy tag filtering for non-EM
    $tagReport = (($LeaseID === 'Summary')
        || (isset($_GET['Rpt']) && in_array($_GET['Rpt'], ['WT','WC'], true))
        || (($LeaseID === '~ALL~') && (isset($_GET['Rpt']) && in_array($_GET['Rpt'], ['CD','CM'], true))));
    $FilterByTag = "";
    if ($tagReport && isset($_GET['Tag']) && $_GET['Tag'] !== 'All') {
        $t = mysqli_real_escape_string($link, $_GET['Tag']);
        $FilterByTag = " AND (t.Tag1 = '{$t}' OR t.Tag2 = '{$t}' OR t.Tag3 = '{$t}' OR t.Tag4 = '{$t}')";
    }

    // 0TL / 1G
    if ($FilterByTag !== "") {
        $RptTankLeases = "0TL" . time() . $ogpUserID;
        $sql = "CREATE TABLE {$RptTankLeases} AS (
                  SELECT t.*, l.PumperID, l.Tag1, l.Tag2, l.Tag3, l.Tag4, l.WellType
                  FROM tanks t
                  LEFT JOIN leases l ON t.LeaseID = l.LeaseID
                )";
        safeCreate($link, $RptTankLeases, $sql);

        $RptGaugedBbls = "1G" . time() . $ogpUserID;
        $sql = 'CREATE TABLE ' . $RptGaugedBbls . ' AS (' . sprintf($GaugedBblsSQLTankLease, $RptTankLeases, $RptTableWhereClause . $FilterByTag) . ')';
        safeCreate($link, $RptGaugedBbls, $sql);
    } else {
        $RptGaugedBbls = "1G" . time() . $ogpUserID;
        $sql = 'CREATE TABLE ' . $RptGaugedBbls . ' (INDEX leasedate (LeaseID, GaugeDate)) AS (' . sprintf($GaugedBblsSQL, $RptTableWhereClause) . ')';
        safeCreate($link, $RptGaugedBbls, $sql);
    }

    // Dispositions
    $RptDispGauges = "1GB" . time() . $ogpUserID;
    $sql = 'CREATE TABLE ' . $RptDispGauges . ' (INDEX leasedate (LeaseID, GaugeDate, GaugeTime, tanktype)) AS (' . sprintf($DispositionGauges, $RptTableWhereClause) . ')';
    safeCreate($link, $RptDispGauges, $sql);

    $RptDispTime = "2DT" . time() . $ogpUserID;
    $sql = 'CREATE TABLE ' . $RptDispTime . ' (INDEX leasedate (LeaseID, GaugeDate)) AS (' . sprintf($DispositionByTimeSQL, $RptDispGauges, $RptTableWhereClause) . ')';
    safeCreate($link, $RptDispTime, $sql);

    $RptDispDay = "2DD" . time() . $ogpUserID;
    $sql = 'CREATE TABLE ' . $RptDispDay . ' (UNIQUE (LeaseID, GaugeDate)) AS (' . sprintf($DispositionByDaySQL, $RptDispTime) . ')';
    safeCreate($link, $RptDispDay, $sql);

    // Merge/Produced/Combine
    $RptMerge = "3M" . time() . $ogpUserID;
    $sql = 'CREATE TABLE ' . $RptMerge . ' (UNIQUE (LeaseID, GaugeDate)) AS ' . sprintf(
        $MergeGaugeDispSQL,
        $RptGaugedBbls,
        $RptDispDay,
        $RptGaugedBbls, $RptGaugedBbls, $RptGaugedBbls, $RptGaugedBbls, $RptGaugedBbls,
        $RptGaugedBbls, $RptGaugedBbls, $RptGaugedBbls, $RptGaugedBbls, $RptGaugedBbls,
        $RptDispDay
    );
    safeCreate($link, $RptMerge, $sql);

    $RptPriorGauge = "4APG" . time() . $ogpUserID;
    $sql = 'CREATE TABLE ' . $RptPriorGauge . ' AS (' . sprintf($PriorGaugeSQL, $RptMerge, $RptMerge) . ')';
    safeCreate($link, $RptPriorGauge, $sql);

    $RptProduced = "4BOH" . time() . $ogpUserID;
    $sql = 'CREATE TABLE ' . $RptProduced . ' AS (' . sprintf($OHProducedSQL, $RptPriorGauge, $RptMerge) . ')';
    safeCreate($link, $RptProduced, $sql);

    $RptCombine = "5C" . time() . $ogpUserID;
    $sql = 'CREATE TABLE ' . $RptCombine . ' (INDEX LeaseDate (LeaseID, GaugeDate)) AS (' . sprintf($CombineSQL, $RptProduced, $RptDispDay) . ')';
    safeCreate($link, $RptCombine, $sql);

    // Choose daily/summary SQL
    if (isset($_GET['24']) && $_GET['24'] === "Y") {
        $DailyReportToUse   = $DailyReport24SQL;
        $SummaryReportToUse = $SummaryReport24SQL;
    } else {
        $DailyReportToUse   = $DailyReportSQL;
        $SummaryReportToUse = $SummaryReportSQL;
    }

    $RptReport = "6R" . time() . $ogpUserID;

    // Generic date filters
    $DisplayWhereStr = sprintf(
        " WHERE GaugeDate BETWEEN %s AND %s",
        GetSQLValueString($link, date('Y-m-d', $mydate1), "date"),
        GetSQLValueString($link, date('Y-m-d', $mydate2), "date")
    );
    $DisplayWhereStrR = sprintf(
        " WHERE r.GaugeDate BETWEEN %s AND %s",
        GetSQLValueString($link, date('Y-m-d', $mydate1), "date"),
        GetSQLValueString($link, date('Y-m-d', $mydate2), "date")
    );

    // Summary/WT/WC legacy path
    if (($LeaseID === 'Summary') || (isset($_GET['Rpt']) && in_array($_GET['Rpt'], ['WT','WC'], true))) {
        if (!empty($_GET['Tag']) && $_GET['Tag'] !== 'All') {
            $t = mysqli_real_escape_string($link, $_GET['Tag']);
            $DisplayWhereStr .= " AND (TAG1='{$t}' OR TAG2='{$t}' OR TAG3='{$t}' OR TAG4='{$t}')";
        }
        $invId = currentInvestorId($link);
        if (!empty($invId)) {
            $invEsc = mysqli_real_escape_string($link, $invId);
            $DisplayWhereStr .= " AND (Investor1='{$invEsc}' OR Investor2='{$invEsc}')";
        }
        if (!empty($_GET['Pumper'])) {
            $q = sprintf("SELECT * FROM users WHERE userid=%s", GetSQLValueString($link, $_GET['Pumper'], "text"));
            $rs = mysqli_query($link, $q) or die(mysqli_error($link));
            $row = mysqli_fetch_assoc($rs);
            if (!empty($row['GroupID'])) {
                $gid = mysqli_real_escape_string($link, $row['GroupID']);
                $DisplayWhereStr .= " AND (GroupID='{$gid}')";
            } else {
                $p = mysqli_real_escape_string($link, $_GET['Pumper']);
                $DisplayWhereStr .= " AND (pumperid='{$p}' OR reliefid='{$p}')";
            }
        }

        $sql = 'CREATE TABLE ' . $RptReport . ' AS (' . sprintf($SummaryReportToUse, $RptCombine, $RptCombine, $RptCombine, $RptCombine) . $DisplayWhereStr . ' GROUP BY LeaseID)';
        safeCreate($link, $RptReport, $sql);

        $avgdays = ($avgmethod === 'AllDays') ? $alldays : "numdays";

        $query_getHistory = sprintf(
            "SELECT * ,
                    ROUND(Produced*r.WIDecimal*r.NetLeaseDecimal,2) AS NIProduced,
                    ROUND(Produced*r.WIDecimal,2)                    AS WIProduced,
                    ROUND(Produced/%s,2)                              AS AvgProduced,
                    ROUND(WaterTotal/%s,2)                            AS AvgWater,
                    ROUND(WaterInjectedTotal/%s,2)                    AS AvgWaterInjected,
                    ROUND(Gas/%s,2)                                   AS AvgGas,
                    ROUND(ROUND(Produced*r.WIDecimal*r.NetLeaseDecimal,2)/%s,2) AS AvgNIProduced,
                    ROUND(ROUND(Produced*r.WIDecimal,2)/%s,2)               AS AvgWIProduced
             FROM %s r
             LEFT JOIN leases l ON r.LeaseID=l.LeaseID
             ORDER BY l.ReportOrder",
            $avgdays,$avgdays,$avgdays,$avgdays,$avgdays,$avgdays,$RptReport
        );

        $query_getSumHistory = sprintf(
            "SELECT SUM(Produced) AS SumProduced,
                    SUM(ROUND(Produced/%s,2)) AS AvgProduced,
                    SUM(ROUND(Produced*WIDecimal*NetLeaseDecimal,2)) AS SumNIProduced,
                    SUM(ROUND(ROUND(Produced*WIDecimal*NetLeaseDecimal,2)/%s,2)) AS AvgNIProduced,
                    SUM(ROUND(Produced*WIDecimal,2)) AS SumWIProduced,
                    SUM(ROUND(ROUND(Produced*WIDecimal,2)/%s,2)) AS AvgWIProduced,
                    SUM(RunBbls) AS SumRunBbls,
                    SUM(TransferBbls) AS SumTransferBbls,
                    SUM(DrawBbls) AS SumDrawBbls,
                    SUM(WaterHauledBbls) AS SumWaterHauledBbls,
                    SUM(WaterTotal) AS SumWater,
                    SUM(ROUND(WaterTotal/%s,0)) AS AvgWater,
                    SUM(WaterInjectedTotal) AS SumWaterInjected,
                    SUM(ROUND(WaterInjectedTotal/%s,0)) AS AvgWaterInjected,
                    SUM(Gas) AS SumGas,
                    SUM(ROUND(Gas/%s,0)) AS AvgGas,
                    SUM(LastOH) AS SumOnHand
             FROM %s",
            $avgdays,$avgdays,$avgdays,$avgdays,$avgdays,$avgdays,$RptReport
        );

    } else {
        // standard branches
        if (isset($_GET['Rpt']) && $_GET['Rpt'] === 'Y') {
            $sql = 'CREATE TABLE ' . $RptReport . ' AS (' . sprintf($DailyReportToUse, $RptCombine) . $DisplayWhereStr . ')';
            safeCreate($link, $RptReport, $sql);

            $query_getHistory = "
                SELECT DATE_FORMAT(GaugeDate, '%m/%Y') AS TMonthYear,
                       MONTH(GaugeDate) AS TMonth,
                       YEAR(GaugeDate)  AS TYear,
                       SUM(Produced)    AS SumProduced,
                       SUM(RunBbls)     AS SumRunBbls,
                       SUM(TransferBbls) AS SumTransferBbls,
                       SUM(DrawBbls)    AS SumDrawBbls,
                       SUM(WaterHauledBbls) AS SumWaterHauledBbls,
                       SUM(WaterTotal)  AS SumWater,
                       SUM(WaterInjectedTotal) AS SumWaterInjected,
                       SUM(Gas)         AS SumGas,
                       MAX(tbg)         AS MaxTbg,
                       AVG(tbg)         AS AvgTbg
                FROM {$RptReport}
                GROUP BY TMonthYear
                ORDER BY CONCAT(SUBSTRING(TMonthYear,4,4), SUBSTRING(TMonthYear,1,2))";

            $query_getSumHistory = sprintf(
                "SELECT SUM(Produced) AS SumProduced,
                        SUM(RunBbls) AS SumRunBbls,
                        SUM(TransferBbls) AS SumTransferBbls,
                        SUM(DrawBbls) AS SumDrawBbls,
                        SUM(WaterHauledBbls) AS SumWaterHauledBbls,
                        SUM(WaterTotal) AS SumWater,
                        SUM(WaterInjectedTotal) AS SumWaterInjected,
                        SUM(Gas) AS SumGas
                 FROM %s",
                $RptReport
            );

        } elseif (isset($_GET['Rpt']) && $_GET['Rpt'] === 'CD') {
            $sql = 'CREATE TABLE ' . $RptReport . ' AS (' . sprintf($DailyReportToUse, $RptCombine) . $DisplayWhereStr . ')';
            safeCreate($link, $RptReport, $sql);

            $query_getHistory = sprintf(
                "SELECT DATE(GaugeDate) AS GaugeDate,
                        SUM(Produced) AS Produced,
                        SUM(Produced*WIDecimal*NetLeaseDecimal) AS NIProduced,
                        SUM(RunBbls) AS RunBbls,
                        SUM(TransferBbls) AS SumTransferBbls,
                        SUM(DrawBbls) AS DrawBbls,
                        SUM(WaterHauledBbls) AS WaterHauledBbls,
                        SUM(WaterTotal) AS WaterTotal,
                        SUM(WaterTotal) AS ProducedWaterTotal,
                        SUM(WaterInjectedTotal) AS InjectedWaterTotal,
                        SUM(Gas) AS Gas,
                        MIN(pocrtPct) AS pocrtPct,
                        MAX(WellType) AS WellType,
                        SUM(tbg) AS tbg,
                        SUM(csg) AS csg
                 FROM %s
                 GROUP BY DATE(GaugeDate)",
                $RptReport
            );

            $query_getSumHistory = sprintf(
                "SELECT SUM(Produced) AS SumProduced,
                        SUM(Produced*WIDecimal*NetLeaseDecimal) AS SumNIProduced,
                        SUM(RunBbls) AS SumRunBbls,
                        SUM(TransferBbls) AS SumTransferBbls,
                        SUM(DrawBbls) AS SumDrawBbls,
                        SUM(WaterHauledBbls) AS SumWaterHauledBbls,
                        SUM(WaterTotal) AS SumWater,
                        SUM(WaterInjectedTotal) AS SumWaterInjected,
                        SUM(Gas) AS SumGas
                 FROM %s",
                $RptReport
            );

        } elseif (isset($_GET['Rpt']) && $_GET['Rpt'] === 'EM') {
            // EMAIL-FRIENDLY path
            $tagsCsv     = isset($_GET['TagsCsv'])    ? (string)$_GET['TagsCsv']    : '';
            $pumpersCsv  = isset($_GET['PumpersCsv']) ? (string)$_GET['PumpersCsv'] : '';
            $tagsList    = parseCsvList($tagsCsv, 500, 32);
            $pumpersList = parseCsvList($pumpersCsv, 500, 64);
            $investorId  = currentInvestorId($link);

            // 1) Base rows into R
            $sql = 'CREATE TABLE ' . $RptReport . ' AS (' . sprintf($DailyReportToUse, $RptCombine) . $DisplayWhereStr . ')';
            safeCreate($link, $RptReport, $sql);

            // 2) Images
            $RptImages = 'EMI' . time() . $ogpUserID;
            $sql = sprintf(
                "CREATE TABLE %s AS
                 SELECT leaseid AS LeaseID, DATE(gaugedate) AS GaugeDate, COUNT(ImgRecID) AS ImageCount
                 FROM images
                 WHERE DATE(gaugedate) BETWEEN %s AND %s
                 GROUP BY leaseid, DATE(gaugedate)",
                $RptImages,
                GetSQLValueString($link, date('Y-m-d', $mydate1), "date"),
                GetSQLValueString($link, date('Y-m-d', $mydate2), "date")
            );
            safeCreate($link, $RptImages, $sql);

            // 3) Comments
            $RptComments = 'EMC' . time() . $ogpUserID;
            $sql = sprintf(
                "CREATE TABLE %s AS
                 SELECT g.LeaseID, DATE(g.GaugeDate) AS GaugeDate,
                        TRIM(GROUP_CONCAT(NULLIF(TRIM(g.Comment),'') SEPARATOR ' / ')) AS Comment
                 FROM dailygauges g
                 WHERE g.GaugeType='G' AND g.GaugeDate BETWEEN %s AND %s
                 GROUP BY g.LeaseID, DATE(g.GaugeDate)",
                $RptComments,
                GetSQLValueString($link, date('Y-m-d', $mydate1), "date"),
                GetSQLValueString($link, date('Y-m-d', $mydate2), "date")
            );
            safeCreate($link, $RptComments, $sql);

            // 4) OnHand helper
            $RptOnHand = 'EMOH' . time() . $ogpUserID;
            $sql = sprintf(
                "CREATE TABLE %s AS
                 SELECT r.LeaseID, DATE(r.GaugeDate) AS GaugeDate,
                        COALESCE(MAX(NULLIF(r.OnHand,0)),0) AS OnHand
                 FROM %s r
                 GROUP BY r.LeaseID, DATE(r.GaugeDate)",
                $RptOnHand, $RptReport
            );
            safeCreate($link, $RptOnHand, $sql);

            // 5) Build filter fragments
            $extra = [];

            if (!empty($investorId)) {
                $q = GetSQLValueString($link, $investorId, "text");
                $extra[] = "(l.Investor1 = {$q} OR l.Investor2 = {$q})";
            }

            if (!empty($tagsList)) {
                $in = []; foreach ($tagsList as $t) { $in[] = GetSQLValueString($link, $t, "text"); }
                $ilist = implode(',', $in);
                $extra[] = "(l.Tag1 IN ({$ilist}) OR l.Tag2 IN ({$ilist}) OR l.Tag3 IN ({$ilist}) OR l.Tag4 IN ({$ilist}))";
            }

            if (!empty($pumpersList)) {
                $uin = []; foreach ($pumpersList as $u) { $uin[] = GetSQLValueString($link, $u, "text"); }
                $userGroups = []; $fallbackUsers = []; $seen = [];

                if (!empty($uin)) {
                    $sqlUG = "SELECT userid, GroupID FROM users WHERE userid IN (".implode(',', $uin).")";
                    $rsUG  = mysqli_query($link, $sqlUG) or die(mysqli_error($link));
                    while ($rowUG = mysqli_fetch_assoc($rsUG)) {
                        $uid = (string)$rowUG['userid']; $seen[$uid] = true;
                        $gid = trim((string)$rowUG['GroupID']);
                        if ($gid !== '') $userGroups[$gid] = true; else $fallbackUsers[$uid] = true;
                    }
                }
                foreach ($pumpersList as $u) { if (empty($seen[$u])) $fallbackUsers[$u] = true; }

                $p = [];
                if (!empty($userGroups)) {
                    $gin = []; foreach (array_keys($userGroups) as $g) { $gin[] = GetSQLValueString($link, $g, "text"); }
                    $p[] = "l.GroupID IN (".implode(',', $gin).")";
                }
                if (!empty($fallbackUsers)) {
                    $uin2 = []; foreach (array_keys($fallbackUsers) as $u) { $uin2[] = GetSQLValueString($link, $u, "text"); }
                    $p[] = "(l.PumperID IN (".implode(',', $uin2).") OR l.ReliefID IN (".implode(',', $uin2)."))";
                }
                if (!empty($p)) $extra[] = '(' . implode(' OR ', $p) . ')';
            }

            $extraWhere = !empty($extra) ? (' AND ' . implode(' AND ', $extra)) : '';

            // 6) Final EM aggregation
            $query_getHistory = sprintf(
                "SELECT
                     r.LeaseID,
                     DATE(r.GaugeDate) AS GaugeDate,
                     MAX(l.LeaseName)  AS Location,
                     MAX(l.PumperID)   AS PumperID,
                     SUM(r.Produced)   AS Produced,
                     SUM(r.Produced*r.WIDecimal*r.NetLeaseDecimal) AS NIProduced,
                     SUM(r.RunBbls)    AS RunBbls,
                     SUM(r.TransferBbls) AS SumTransferBbls,
                     SUM(r.DrawBbls)   AS DrawBbls,
                     SUM(r.WaterHauledBbls) AS WaterHauledBbls,
                     SUM(r.WaterTotal) AS WaterTotal,
                     SUM(r.WaterTotal) AS ProducedWaterTotal,
                     SUM(r.WaterInjectedTotal) AS InjectedWaterTotal,
                     SUM(r.Gas)        AS Gas,
                     MIN(r.pocrtPct)   AS pocrtPct,
                     MAX(r.WellType)   AS WellType,
                     SUM(r.tbg)        AS tbg,
                     SUM(r.csg)        AS csg,
                     COALESCE(MAX(i.ImageCount),0) AS ImageCount,
                     COALESCE(MAX(oh.OnHand),0)    AS AsOfOH,
                     COALESCE(MAX(c.Comment),'')   AS Comment,
                     MAX(l.ReportOrder)            AS ReportOrder
                 FROM %s r
                 LEFT JOIN leases  l ON l.LeaseID = r.LeaseID
                 LEFT JOIN %s i    ON i.LeaseID = r.LeaseID AND i.GaugeDate = DATE(r.GaugeDate)
                 LEFT JOIN %s oh   ON oh.LeaseID = r.LeaseID AND oh.GaugeDate = DATE(r.GaugeDate)
                 LEFT JOIN %s c    ON c.LeaseID  = r.LeaseID AND c.GaugeDate = DATE(r.GaugeDate)
                 %s%s
                 GROUP BY r.LeaseID, DATE(r.GaugeDate)
                 ORDER BY MAX(l.ReportOrder), r.LeaseID, DATE(r.GaugeDate)",
                $RptReport, $RptImages, $RptOnHand, $RptComments, $DisplayWhereStrR, $extraWhere
            );

            $query_getSumHistory = sprintf(
                "SELECT
                     SUM(Produced)                           AS SumProduced,
                     SUM(Produced*WIDecimal*NetLeaseDecimal) AS SumNIProduced,
                     SUM(RunBbls)                            AS SumRunBbls,
                     SUM(TransferBbls)                       AS SumTransferBbls,
                     SUM(DrawBbls)                           AS SumDrawBbls,
                     SUM(WaterHauledBbls)                    AS SumWaterHauledBbls,
                     SUM(WaterTotal)                         AS SumWater,
                     SUM(WaterInjectedTotal)                 AS SumWaterInjected,
                     SUM(Gas)                                AS SumGas,
                     (SELECT SUM(OnHand) FROM %s)            AS SumOnHand
                 FROM %s",
                $RptOnHand, $RptReport
            );

        } elseif (isset($_GET['Rpt']) && $_GET['Rpt'] === 'CM') {
            $sql = 'CREATE TABLE ' . $RptReport . ' AS (' . sprintf($DailyReportToUse, $RptCombine) . $DisplayWhereStr . ')';
            safeCreate($link, $RptReport, $sql);

            $query_getHistory = "SELECT DATE_FORMAT(GaugeDate,'%m-%Y') AS MonthYear,
                                        SUM(Produced) AS Produced,
                                        SUM(Produced*WIDecimal*NetLeaseDecimal) AS NIProduced,
                                        SUM(RunBbls) AS RunBbls,
                                        SUM(TransferBbls) AS SumTransferBbls,
                                        SUM(DrawBbls) AS SumDrawBbls,
                                        SUM(WaterHauledBbls) AS SumWaterHauledBbls,
                                        SUM(WaterTotal) AS WaterTotal,
                                        SUM(WaterTotal) AS ProducedWaterTotal,
                                        SUM(WaterInjectedTotal) AS InjectedWaterTotal,
                                        SUM(WaterTotal*WIDecimal*NetLeaseDecimal) AS NIWaterTotal,
                                        SUM(WaterInjectedTotal*WIDecimal*NetLeaseDecimal) AS NIWaterInjectedTotal,
                                        SUM(Gas) AS Gas,
                                        SUM(Gas) AS NIGas,
                                        SUM(tbg) AS tbg,
                                        SUM(csg) AS csg
                                 FROM {$RptReport}
                                 GROUP BY EXTRACT(YEAR_MONTH FROM GaugeDate)";

            $query_getSumHistory = sprintf(
                "SELECT SUM(Produced) AS SumProduced,
                        SUM(Produced*WIDecimal*NetLeaseDecimal) AS SumNIProduced,
                        SUM(RunBbls) AS SumRunBbls,
                        SUM(TransferBbls) AS SumTransferBbls,
                        SUM(DrawBbls) AS SumDrawBbls,
                        SUM(WaterHauledBbls) AS SumWaterHauledBbls,
                        SUM(WaterTotal) AS SumWater,
                        SUM(WaterInjectedTotal) AS SumWaterInjected,
                        SUM(WaterTotal*WIDecimal*NetLeaseDecimal) AS SumNIWater,
                        SUM(WaterInjectedTotal*WIDecimal*NetLeaseDecimal) AS SumNIWaterInjected,
                        SUM(Gas) AS SumGas,
                        SUM(Gas) AS SumNIGas
                 FROM %s",
                $RptReport
            );

        } elseif (isset($_GET['Rpt']) && $_GET['Rpt'] === 'M') {
            $sql = 'CREATE TABLE ' . $RptReport . ' AS (' . sprintf($DailyReportToUse, $RptCombine) . $DisplayWhereStr . ')';
            safeCreate($link, $RptReport, $sql);

            $query_getHistory = "SELECT
                                    LeaseID, API, LeaseName, GaugeDate,
                                    DATE_FORMAT(GaugeDate,'%m-%Y') AS MonthYear,
                                    SUM(Produced) AS Produced,
                                    SUM(Produced*WIDecimal*NetLeaseDecimal) AS NIProduced,
                                    SUM(RunBbls) AS RunBbls,
                                    SUM(TransferBbls) AS SumTransferBbls,
                                    SUM(DrawBbls) AS SumDrawBbls,
                                    SUM(WaterHauledBbls) AS SumWaterHauledBbls,
                                    SUM(WaterTotal) AS WaterTotal,
                                    SUM(WaterInjectedTotal) AS InjectedWaterTotal,
                                    SUM(WaterTotal*WIDecimal*NetLeaseDecimal) AS NIWaterTotal,
                                    SUM(WaterInjectedTotal*WIDecimal*NetLeaseDecimal) AS NIWaterInjectedTotal,
                                    SUM(Gas) AS Gas,
                                    SUM(Gas) AS NIGas,
                                    SUM(CASE WHEN (Produced+WaterTotal+WaterInjectedTotal+Gas)>0 THEN 1 ELSE 0 END) AS DaysOn
                                 FROM {$RptReport}
                                 GROUP BY LeaseID, EXTRACT(YEAR_MONTH FROM GaugeDate)";

            $query_getSumHistory = sprintf(
                "SELECT SUM(Produced) AS SumProduced,
                        SUM(Produced*WIDecimal*NetLeaseDecimal) AS SumNIProduced,
                        SUM(RunBbls) AS SumRunBbls,
                        SUM(TransferBbls) AS SumTransferBbls,
                        SUM(DrawBbls) AS SumDrawBbls,
                        SUM(WaterHauledBbls) AS SumWaterHauledBbls,
                        SUM(WaterTotal) AS SumWater,
                        SUM(WaterInjectedTotal) AS SumWaterInjected,
                        SUM(Gas) AS SumGas,
                        SUM(Gas) AS SumNIGas
                 FROM %s",
                $RptReport
            );

        } else {
            $sql = 'CREATE TABLE ' . $RptReport . ' AS (' . sprintf($DailyReportToUse, $RptCombine) . $DisplayWhereStr . ')';
            safeCreate($link, $RptReport, $sql);

            $query_getHistory = sprintf(
                "SELECT r.*,
                        (r.Produced*r.WIDecimal*r.NetLeaseDecimal) AS NIProduced,
                        (r.WaterTotal*r.WIDecimal*r.NetLeaseDecimal) AS NIWater,
                        (r.WaterInjectedTotal*r.WIDecimal*r.NetLeaseDecimal) AS NIWaterInjected,
                        l.ReportOrder
                 FROM %s r
                 LEFT JOIN leases l ON r.LeaseID=l.LeaseID
                 ORDER BY l.ReportOrder, r.GaugeDate",
                $RptReport
            );
            $query_getSumHistory = sprintf(
                "SELECT SUM(Produced) AS SumProduced,
                        SUM(Produced*WIDecimal*NetLeaseDecimal) AS SumNIProduced,
                        SUM(RunBbls) AS SumRunBbls,
                        SUM(TransferBbls) AS SumTransferBbls,
                        SUM(DrawBbls) AS SumDrawBbls,
                        SUM(WaterHauledBbls) AS SumWaterHauledBbls,
                        SUM(WaterTotal) AS SumWater,
                        SUM(WaterInjectedTotal) AS SumWaterInjected,
                        SUM(WaterTotal*WIDecimal*NetLeaseDecimal) AS SumNIWater,
                        SUM(WaterInjectedTotal*WIDecimal*NetLeaseDecimal) AS SumNIWaterInjected,
                        SUM(Gas) AS SumGas,
                        SUM(Gas) AS SumNIGas
                 FROM %s",
                $RptReport
            );
        }
    }

    // Execute final queries (history & sums) or write to AR tables
    if (!empty($query_getHistory)) {
        if (isset($AutoReport) && $AutoReport === 'Y') {
            $RptAutoReportTbl = 'ARProduction';
            if (mysqli_query($link, "DESCRIBE {$RptAutoReportTbl}")) {
                mysqli_query($link, "DROP TABLE {$RptAutoReportTbl}") or die(mysqli_error($link));
            }
            $mk = 'CREATE TABLE '.$RptAutoReportTbl.' AS ('.$query_getHistory.')';
            safeCreate($link, $RptAutoReportTbl, $mk);
        } else {
            $getHistory = mysqli_query($link, $query_getHistory) or die(mysqli_error($link));
            $row_getHistory = mysqli_fetch_assoc($getHistory);
            $totalRows_getHistory = mysqli_num_rows($getHistory);

            $getSumHistory = mysqli_query($link, $query_getSumHistory) or die(mysqli_error($link));
            $row_getSumHistory = mysqli_fetch_assoc($getSumHistory);
            $totalRows_getSumHistory = mysqli_num_rows($getSumHistory);
        }
    }

} catch (Exception $e) {
    $__err = $e;

} finally {
    if (isset($link) && $link instanceof mysqli) {
        foreach ([
            $RptMinGauges,
            $RptTankLeases,
            $RptGaugedBbls,
            $RptDispGauges,
            $RptDispTime,
            $RptDispDay,
            $RptMerge,
            $RptPriorGauge,
            $RptProduced,
            $RptCombine,
            (isset($_GET['Rpt']) && in_array($_GET['Rpt'], ['WT','WA','WC'], true)) ? '' : $RptReport,
            $RptImages,
            $RptOnHand,
            $RptComments
        ] as $tbl) {
            if (!empty($tbl)) { dropTemp($link, $tbl); }
        }
        @mysqli_close($link);
    }

    if (isset($__err)) {
        header("Location: ogp_Login.php?result=1"); exit;
    }
}
?>
