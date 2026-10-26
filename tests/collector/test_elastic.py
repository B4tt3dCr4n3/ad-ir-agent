from adir.collector.elastic import extract_techniques, hit_to_alert, hit_to_event


def test_hit_to_event_maps_ecs_fields():
    hit = {
        "_id": "AaF5s0Uw",
        "_source": {
            "@timestamp": "2026-10-27T01:32:19.335Z",
            "winlog": {
                "channel": "Security",
                "event_data": {"ServiceName": "svc", "TicketEncryptionType": "0x17"},
            },
            "host": {"name": "coruscant"},
            "event": {"code": "4769", "action": "kerberos-service-ticket-requested"},
            "user": {"name": "user.a"},
        },
    }
    e = hit_to_event(hit)
    assert e.event_id == "AaF5s0Uw"
    assert e.channel == "Security" and e.code == "4769"
    assert e.host == "coruscant" and e.account == "user.a"
    assert e.raw["ServiceName"] == "svc"
    assert e.timestamp.tzinfo is not None


def test_hit_to_event_sysmon_and_missing_fields():
    hit = {
        "_id": "x",
        "_source": {
            "@timestamp": "2026-10-27T01:00:00.000Z",
            "winlog": {"channel": "Microsoft-Windows-Sysmon/Operational"},
            "host": {"name": "hoth"},
            "event": {"code": 10},
        },
    }
    e = hit_to_event(hit)
    assert e.channel == "Microsoft-Windows-Sysmon/Operational"
    assert e.code == "10"  # число приводиться до рядка
    assert e.account is None and e.raw == {}


def test_extract_techniques_dedup_and_subtechnique():
    threat = [
        {
            "technique": [
                {"id": "T1021", "subtechnique": [{"id": "T1021.002"}]},
                {"id": "T1021"},
            ]
        },
        {"technique": [{"id": "T1569", "subtechnique": [{"id": "T1569.002"}]}]},
    ]
    assert extract_techniques(threat) == ["T1021", "T1021.002", "T1569", "T1569.002"]
    assert extract_techniques(None) == []


def test_hit_to_alert_maps_fields():
    hit = {
        "_id": "alert1",
        "_source": {
            "@timestamp": "2026-10-26T19:26:37.259Z",
            "kibana.alert.rule.name": "Potential Credential Access via DCSync",
            "kibana.alert.rule.uuid": "uuid-123",
            "kibana.alert.rule.version": 5,
            "kibana.alert.original_time": "2026-10-27T00:33:15.488Z",
            "kibana.alert.severity": "high",
            "host": {"name": "hoth"},
            "user": {"name": "adm"},
            "kibana.alert.rule.threat": [
                {"technique": [{"id": "T1003", "subtechnique": [{"id": "T1003.006"}]}]}
            ],
        },
    }
    a = hit_to_alert(hit)
    assert a.alert_id == "alert1" and a.rule_id == "uuid-123"
    assert a.rule_name.startswith("Potential Credential") and a.rule_version == 5
    assert a.severity == "high" and a.host == "hoth" and a.account == "adm"
    assert a.technique_ids == ["T1003", "T1003.006"]
    # timestamp береться з original_time, не з @timestamp
    assert a.timestamp.isoformat().startswith("2026-10-27T00:33:15")


def test_hit_to_alert_nested_source_shape():
    # поля можуть прийти вкладеними (kibana: {alert: {...}})
    hit = {
        "_id": "a2",
        "_source": {
            "@timestamp": "2026-10-26T19:00:00.000Z",
            "kibana": {"alert": {"rule": {"name": "R", "uuid": "u"}, "severity": "low"}},
            "host": {"name": "srv"},
        },
    }
    a = hit_to_alert(hit)
    assert a.rule_name == "R" and a.rule_id == "u" and a.severity == "low"
    assert a.technique_ids == [] and a.rule_version is None


def test_skew_from_buckets_and_threshold():
    from adir.collector.elastic import skew_from_buckets, skewed_hosts

    buckets = [
        {
            "key": "hoth",
            "created": {"value": 1_000_000 + 6 * 3600 * 1000},
            "ingested": {"value": 1_000_000},
        },
        {"key": "elastic", "created": {"value": 1_000_500}, "ingested": {"value": 1_000_000}},
        {"key": "empty", "created": {"value": None}, "ingested": {"value": 1}},
    ]
    skew = skew_from_buckets(buckets)
    assert skew == {"hoth": 21600.0, "elastic": 0.5}
    assert skewed_hosts(skew, 60) == {"hoth": 21600.0}
    assert skewed_hosts({"x": -120.0}, 60) == {"x": -120.0}
