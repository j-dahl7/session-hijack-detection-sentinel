"""Run the actual PowerShell orchestration with no Azure/Graph transport."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
HARNESS = r'''
$ErrorActionPreference = 'Stop'
$global:Calls = [Collections.Generic.List[string]]::new()
$global:Bodies = [Collections.Generic.List[object]]::new()
$testWorkspace = '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/lab-rg/providers/Microsoft.OperationalInsights/workspaces/lab-law'
function global:az {
    $request = $args -join ' '
    $global:Calls.Add($request)
    if ($request -match '^cloud show') { return 'https://management.usgovcloudapi.net/' }
    if ($request -match '^extension list') {
        if ($env:REPAIR_CASE -eq 'missing_extension') { return '[]' }
        return '[{"name":"log-analytics"}]'
    }
    if ($request -match '^monitor log-analytics workspace show') {
        return (@{ id=$testWorkspace;customerId='customer';location='usgovvirginia' } | ConvertTo-Json)
    }
    if ($request -match 'onboardingStates') { return '{"value":[{"name":"default"}]}' }
    if ($request -match 'diagnosticSettings') {
        $target = if ($env:REPAIR_CASE -eq 'wrong_workspace') { $testWorkspace.Replace('/workspaces/lab-law','/workspaces/lab-law-other') } else { $testWorkspace.ToUpperInvariant() + '/' }
        return (@{value=@(@{properties=@{workspaceId=$target;logs=@(@{category='SignInLogs';enabled=$true},@{category='NonInteractiveUserSignInLogs';enabled=$true})}})} | ConvertTo-Json -Depth 10)
    }
    if ($request -match '^monitor log-analytics query') { return '[]' }
    if ($request -match '--method GET' -and $request -match 'alertRules') {
        if ($env:REPAIR_CASE -like 'legacy_*') {
            if ($global:Deleted -and $env:REPAIR_CASE -ne 'legacy_pending') { return '{"value":[]}' }
            $global:Reads++
            $name = 'LAB - CAE Revocation Followed by New Location Auth'
            $owner = 'nine-lives-zero-trust:session-hijack-detection-sentinel'
            $hash = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes("$testWorkspace|$owner|rule:$name"))
            $id = [guid]::new([byte[]]$hash[0..15]).ToString()
            if ($global:Reads -gt 1 -and $env:REPAIR_CASE -eq 'legacy_drift') { $owner = 'changed' }
            return (@{value=@(@{name=$id;properties=@{displayName=$name;description="[Owner: $owner]"}})} | ConvertTo-Json -Depth 10)
        }
        return '{"value":[]}'
    }
    if ($request -match '^resource list') {
        if ($env:REPAIR_CASE -eq 'workbook_conflict') {
            return '[{"name":"foreign-workbook","tags":{"hidden-title":"Session Hijack Threat Dashboard"}}]'
        }
        return '[]'
    }
    if ($request -match '--method DELETE') { $global:Deleted=$true; return }
    if ($request -match '--method PUT') {
        $file = $args[[Array]::IndexOf($args,'--body')+1].Substring(1)
        $body = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json -Depth 100
        $global:Bodies.Add($body)
        $url = $args[[Array]::IndexOf($args,'--url')+1]
        $name = ($url -split '\?')[0].Split('/')[-1]
        return (@{name=$name;properties=$body.properties} | ConvertTo-Json -Depth 100)
    }
    throw "Unexpected offline command: $request"
}
$failure=$null; $output=''
try {
    if ($env:REPAIR_CASE -like 'legacy_*') {
        $output=& (Join-Path $env:LAB_ROOT 'scripts/Deploy-Lab.ps1') -ResourceGroup lab-rg -WorkspaceName lab-law -Destroy -WhatIf:($env:REPAIR_CASE -eq 'legacy_preview') 3>&1 6>&1 | Out-String
    } else {
        $output=& (Join-Path $env:LAB_ROOT 'scripts/Deploy-Lab.ps1') -ResourceGroup lab-rg -WorkspaceName lab-law 3>&1 6>&1 | Out-String
    }
} catch { $failure=$_.Exception.Message }
'RESULT:' + (@{error=$failure;output=$output;calls=@($global:Calls.ToArray());bodies=@($global:Bodies.ToArray())} | ConvertTo-Json -Depth 100 -Compress)
'''


@unittest.skipUnless(shutil.which('pwsh'), 'PowerShell 7 is required')
class ReviewRepairTests(unittest.TestCase):
    def run_case(self, case):
        result = subprocess.run(['pwsh','-NoProfile','-NonInteractive','-Command',HARNESS],
            env={**os.environ,'LAB_ROOT':str(ROOT),'REPAIR_CASE':case},
            capture_output=True,text=True,timeout=40,check=False)
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        return json.loads(next(line[7:] for line in result.stdout.splitlines() if line.startswith('RESULT:')))

    def test_workbook_conflict_stops_before_any_rule_write(self):
        result=self.run_case('workbook_conflict')
        self.assertIn('non-lab workbook', result['error'])
        self.assertEqual(result['bodies'], [])
        self.assertFalse(any('--method PUT' in call or '--method DELETE' in call for call in result['calls']))

    def test_diagnostic_target_uses_exact_resource_id_and_active_cloud(self):
        for case, expected in [('wrong_workspace', 'NOT FOUND'), ('matching_workspace','Enabled ->')]:
            with self.subTest(case=case):
                result=self.run_case(case)
                self.assertIsNone(result['error'],result)
                self.assertIn(expected,result['output'])
                calls=[x for x in result['calls'] if 'diagnosticSettings' in x]
                self.assertEqual(len(calls),1)
                self.assertIn('https://management.usgovcloudapi.net/providers/',calls[0])

    def test_deployed_payloads_map_each_result_to_a_stable_account(self):
        result=self.run_case('matching_workspace')
        self.assertIsNone(result['error'],result)
        rules=[body['properties'] for body in result['bodies'] if body['kind']=='Scheduled']
        self.assertEqual(len(rules),5)
        for rule in rules:
            self.assertIs(rule['enabled'],False,'rules deploy disabled unless -EnableRules is supplied')
            self.assertEqual(rule['eventGroupingSettings']['aggregationKind'],'AlertPerResult')
            self.assertEqual(rule['entityMappings'][0]['fieldMappings'],[{'identifier':'AadUserId','columnName':'UserId'}])
            self.assertNotIn('subTechniques',rule)
            self.assertEqual(set(rule['incidentConfiguration']['groupingConfiguration']),
                {'enabled','reopenClosedIncident','lookbackDuration','matchingMethod'})
            self.assertIn('UserId',rule['query'].split('| project')[-1])
        self.assertEqual(rules[0]['queryPeriod'],'P14D')
        self.assertEqual(rules[2]['queryPeriod'],'P8D')
        self.assertEqual([r['severity'] for r in rules], ['Medium', 'High', 'Medium', 'Medium', 'Medium'])
        for rule in rules:
            self.assertEqual(rule['queryFrequency'], 'PT1H')
            self.assertEqual(rule['incidentConfiguration']['groupingConfiguration'], {
                'enabled': True, 'reopenClosedIncident': False,
                'lookbackDuration': 'PT5H', 'matchingMethod': 'AllEntities',
            })

    def test_known_owned_legacy_rule_is_included_in_cleanup(self):
        result=self.run_case('legacy_owned')
        self.assertIsNone(result['error'],result)
        self.assertEqual(sum('--method DELETE' in x for x in result['calls']),1)

    def test_cleanup_stops_on_drift_or_unconfirmed_deletion(self):
        for case, message, writes in [('legacy_drift','ownership changed',0), ('legacy_pending','pending',1)]:
            result = self.run_case(case)
            self.assertIn(message, result['error'])
            self.assertEqual(sum('--method DELETE' in x for x in result['calls']), writes)
            self.assertNotIn('Lab resources destroyed', result['output'])

    def test_legacy_cleanup_preview_prints_verified_scope(self):
        result=self.run_case("legacy_preview")
        self.assertIsNone(result["error"])
        self.assertIn("Subscription 00000000-",result["output"])
        self.assertRegex(result["output"], r"Rule [0-9a-f-]{36} .*CAE Revocation .*ownership verified")
        self.assertFalse(any("--method DELETE" in c for c in result["calls"]))

    def test_rule_three_boundary(self):
        query=(ROOT/"detection/analytics-rules.kql").read_text(encoding="utf-8")
        self.assertIn("BaselineHours = (BaselinePeriod - DetectionWindow) / 1h", query)
        self.assertIn("count() / BaselineHours", query)
        self.assertIn("join kind=leftouter (Baseline) on UserId, WindowEnd", query)
        self.assertIn("CurrentCount > BaselineHourlyAvg * SpikeMultiplier and CurrentCount > MinAbsoluteThreshold",query)
        for history,current,expected in ((1670,30,False),(1670,31,True),(167,20,False),(0,20,False),(0,21,True),(0,31,True)):
            self.assertEqual(current > history / 167 * 3 and current > 20,expected)

    def test_surge_revisits_delayed_evidence_and_excludes_window_start(self):
        query = (ROOT / "detection/analytics-rules.kql").read_text()
        self.assertIn("range(ago(2h), now(), 30m)", query)
        self.assertIn("TimeGenerated > WindowEnd - DetectionWindow and TimeGenerated <= WindowEnd", query)
        self.assertIn("TimeGenerated <= WindowEnd - DetectionWindow", query)
        self.assertIn("BaselineHourlyAvg = coalesce(BaselineHourlyAvg, 0.0)", query)
        self.assertIn("SpikeRatio = iff(HasBaseline,", query)
        self.assertIn("summarize arg_max(WindowEnd, *) by UserId", query)

        def newest(events, now=180):
            # Minutes, with each tuple recording event and arrival separately.
            for end in range(now, now - 121, -30):
                recent = [arrival for at, arrival in events if end - 60 < at <= end]
                history = sum(end - 7 * 24 * 60 < at <= end - 60 for at, _ in events)
                if len(recent) > max(20, history / 167 * 3) and max(recent) > now - 120:
                    return end, len(recent), bool(history)
            return None

        # A burst split by the previous hourly boundary would be missed by
        # a single last-hour count. Keep one most recent qualifying window.
        self.assertEqual(newest([(119, 155)] * 10 + [(121, 155)] * 11), (150, 21, False))
        self.assertEqual(newest([(120, 177)] + [(180, 180)] * 21), (180, 21, True))
        self.assertIsNone(newest([(120, 177)] + [(180, 180)] * 20))
        self.assertIsNone(newest([(60, 60)] * 21))
        self.assertEqual(newest([(60, 61)] * 21), (90, 21, False))

    def test_fingerprint_windows_cross_boundaries_without_mixing_sessions(self):
        query = (ROOT / "detection/analytics-rules.kql").read_text()
        self.assertIn("distinct UserId, SessionId, WindowEnd = TimeGenerated", query)
        self.assertIn(") on UserId, SessionId, Bucket", query)
        self.assertIn("TimeGenerated > WindowEnd - TimeWindowHours and TimeGenerated <= WindowEnd", query)
        self.assertIn("summarize arg_max(WindowEnd, *) by UserId, SessionId", query)

        def windows(rows, now=300):
            found = {}
            for user, session, end in {(r[0], r[1], r[2]) for r in rows if r[0] and r[1]}:
                matches = [(arrival, label) for owner, key, at, arrival, label in rows
                           if (owner, key) == (user, session) and end - 240 < at <= end]
                if len({label for _, label in matches}) >= 3 and max(t for t, _ in matches) > now - 120:
                    found[user, session] = max(found.get((user, session), -1), end)
            return found

        first = ("u", "s", 239, 239, "a")
        tied = [("u", "s", 241, 241, name) for name in ("b", "c")]
        self.assertEqual(windows([first, *tied]), {("u", "s"): 241})
        self.assertEqual(windows([first, *tied, ("u", "s", 244, 245, "c")]), {("u", "s"): 244})
        for other in [("u", "different", 239, 239, "a"), ("other", "s", 239, 239, "a"),
                      ("u", "s", 1, 239, "a"), ("u", "", 239, 239, "a")]:
            self.assertEqual(windows([other, *tied]), {})
        self.assertEqual(windows([("u", "s", 2, 239, "a"), *tied]), {("u", "s"): 241})

    def test_failed_required_requests_are_sanitized(self):
        script=r"""
        function global:az { 'private-test-token' }
        function global:Start-Sleep {}
        function global:Invoke-RestMethod {
            $errorObject=[Exception]::new('private-error-body')
            $errorObject | Add-Member Response @{StatusCode=403}
            throw $errorObject
        }
        & (Join-Path $env:LAB_ROOT 'scripts/Test-SessionHijack.ps1') -SkipBurst
        """
        result=subprocess.run(['pwsh','-NoProfile','-NonInteractive','-Command',script],
            env={**os.environ,'LAB_ROOT':str(ROOT)},capture_output=True,text=True,timeout=30)
        self.assertNotEqual(result.returncode,0)
        self.assertIn('Authorization=1', result.stdout)
        self.assertIn('Throttled=0', result.stdout)
        self.assertNotRegex(result.stdout+result.stderr, 'private-|Simulation Complete')

    def test_helper_stops_after_an_earlier_success_and_keeps_lookups_private(self):
        script = r"""
        $global:Count = 0
        function global:az { 'mock' }
        function global:Start-Sleep {}
        function global:Invoke-RestMethod {
            param($Uri)
            $global:Count++
            if ($Uri -match 'ipify') { Write-Host 'unexpected lookup' }
            if ($global:Count -eq 2 -and $env:STOP_CODE) {
                $err = [Exception]::new('test-only')
                $err | Add-Member Response @{StatusCode=[int]$env:STOP_CODE}
                throw $err
            }
            return @{userPrincipalName='example@example.invalid'}
        }
        try {
            & (Join-Path $env:LAB_ROOT 'scripts/Test-SessionHijack.ps1') -SkipBurst:(!$env:STOP_CODE)
        } catch { Write-Host $_.Exception.Message }
        Write-Host "Calls=$global:Count"
        """
        for code in ('', '401', '403', '429'):
            result = subprocess.run(['pwsh', '-NoProfile', '-NonInteractive', '-Command', script],
                env={**os.environ, 'LAB_ROOT':str(ROOT), 'STOP_CODE':code},
                capture_output=True, text=True, timeout=30, check=True)
            self.assertIn('Calls=2' if code else 'Calls=5', result.stdout)
            self.assertIn('No further requests' if code else 'Simulation Complete', result.stdout)
            self.assertNotRegex(result.stdout+result.stderr, 'example.invalid|unexpected lookup|test-only')

    def test_missing_query_extension_fails_before_writes(self):
        result=self.run_case('missing_extension')
        self.assertIn('az extension add --name log-analytics',result['error'])
        self.assertEqual(result['bodies'],[])

    def test_optional_identity_failure_does_not_abort_summary(self):
        script=r'''
        $ErrorActionPreference='Stop'
        function global:az { 'offline-test-token' }
        function global:Start-Sleep {}
        function global:Invoke-RestMethod {
            param($Uri,$Headers,$Method,$ErrorAction)
            if ($Uri -match '\$select=') { throw 'Simulated terminating throttle' }
            if ($Uri -match 'ipify') { return @{ip='192.0.2.1'} }
            return @{displayName='Offline Test';userPrincipalName='test@example.invalid'}
        }
        & (Join-Path $env:LAB_ROOT 'scripts/Test-SessionHijack.ps1') -SkipBurst -ShowIdentity 3>&1 6>&1 | Out-String
        '''
        result=subprocess.run(['pwsh','-NoProfile','-NonInteractive','-Command',script],
            env={**os.environ,'LAB_ROOT':str(ROOT)},capture_output=True,text=True,timeout=30)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('Optional identity lookup failed',result.stdout)
        self.assertIn('Simulation Complete',result.stdout)
        self.assertNotRegex(result.stdout+result.stderr,r'(?i)offline-test-token|get-access-token|authorization: bearer')

    def test_actual_query_variants_keep_exact_parity_and_source_arrival_gates(self):
        deploy=(ROOT/'scripts/Deploy-Lab.ps1').read_text(encoding='utf-8')
        actual=re.findall(r'query\s+= @"\n(.*?)\n"@',deploy,re.S)
        standalone=(ROOT/'detection/analytics-rules.kql').read_text(encoding='utf-8')
        chunks=re.split(r'// RULE \d+:',standalone)[1:]
        self.assertEqual(len(actual),5)
        for query,chunk in zip(actual,chunks):
            extracted=chunk[chunk.index('let '):].split('// ---')[0].strip()
            self.assertEqual(' '.join(query.split()),' '.join(extracted.split()))
            self.assertIn('ingestion_time()',query)
            self.assertRegex(query,r'(LatestEvidence|max_of\([^\n]+\)) > ago\(2h\)')
        self.assertIn('maxif(ArrivalTime, IsUnfamiliar)',actual[0])
        self.assertIn('max_of(RevocationArrival, AuthArrival)',actual[4])
        self.assertIn('(EventTime - PrevTime) / 1h',actual[1])
        self.assertIn('Simultaneous or SpeedKmH',actual[1])
        self.assertEqual(actual[4].count('Time = coalesce(CreatedDateTime, TimeGenerated)'),2)


if __name__=='__main__': unittest.main()
