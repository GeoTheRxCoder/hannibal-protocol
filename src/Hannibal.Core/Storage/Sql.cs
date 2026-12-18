namespace Hannibal.Core.Storage;

/// <summary>
/// Every SQL statement the Core store issues. tests/python/test_sql_statements.py
/// prepares each constant against the migrated schema, so a typo fails CI
/// even where the C# cannot be executed.
/// </summary>
public static class Sql
{
    public const string EventSeqById = "SELECT event_seq FROM security_events WHERE event_id=?";
    public const string InsertEvent = "INSERT INTO security_events(event_id,schema_version,device_id,source_agent,event_type,observed_ms,ingested_ms,correlation_id,subject_key,privacy_class,payload_json) VALUES(?,1,?,'Sentry',?,?,?,?,?,'local_only',?)";
    public const string InsertEventRoot = "INSERT INTO event_roots(event_seq,root_event_id,capture_channel,collector_id) VALUES(?,?,?,?)";
    public const string JournalHead = "SELECT COALESCE(MAX(event_seq),0) FROM security_events";
    public const string ReadEventsAfter = "SELECT e.event_seq,e.event_id,e.device_id,e.event_type,e.observed_ms,e.subject_key,e.payload_json,r.root_event_id,r.capture_channel,r.collector_id FROM security_events e JOIN event_roots r ON r.event_seq=e.event_seq WHERE e.event_seq>? ORDER BY e.event_seq LIMIT ?";
    public const string GetOffset = "SELECT last_event_seq FROM consumer_offsets WHERE consumer_name=?";
    public const string UpsertOffset = "INSERT INTO consumer_offsets(consumer_name,last_event_seq,updated_ms) VALUES(?,?,?) ON CONFLICT(consumer_name) DO UPDATE SET last_event_seq=excluded.last_event_seq, updated_ms=excluded.updated_ms WHERE excluded.last_event_seq>=consumer_offsets.last_event_seq";
    public const string RootOnOtherChannel = "SELECT 1 FROM event_roots WHERE root_event_id=? AND capture_channel<>? LIMIT 1";

    public const string UpsertNode = "INSERT INTO graph_nodes(node_id,device_id,node_type,identity_key,first_seen_ms,last_seen_ms) VALUES(?,?,?,?,?,?) ON CONFLICT(node_id) DO UPDATE SET last_seen_ms=MAX(last_seen_ms,excluded.last_seen_ms), first_seen_ms=MIN(first_seen_ms,excluded.first_seen_ms)";
    public const string UpsertEdge = "INSERT INTO graph_edges(edge_id,source_node_id,target_node_id,relation_type,first_seen_ms,last_seen_ms,confidence) VALUES(?,?,?,?,?,?,?) ON CONFLICT(edge_id) DO UPDATE SET last_seen_ms=MAX(last_seen_ms,excluded.last_seen_ms), first_seen_ms=MIN(first_seen_ms,excluded.first_seen_ms), confidence=MAX(confidence,excluded.confidence)";
    public const string InsertRawEdgeObs = "INSERT OR IGNORE INTO raw_edge_observations(edge_id,event_seq,root_event_id,observed_ms,device_id) VALUES(?,?,?,?,?)";
    public const string LoadEdgeObs = "SELECT s.identity_key,s.node_type,t.identity_key,t.node_type,e.relation_type,o.device_id,o.observed_ms,e.confidence,o.event_seq,o.root_event_id FROM raw_edge_observations o JOIN graph_edges e ON e.edge_id=o.edge_id JOIN graph_nodes s ON s.node_id=e.source_node_id JOIN graph_nodes t ON t.node_id=e.target_node_id WHERE o.device_id=? AND o.observed_ms BETWEEN ? AND ? ORDER BY o.observed_ms LIMIT ?";

    public const string IncidentByKey = "SELECT incident_id FROM incident_keys WHERE device_id=? AND correlation_key=?";
    public const string InsertIncident = "INSERT INTO incidents(incident_id,device_id,status,severity,confidence,opened_ms,updated_ms,reason_json) VALUES(?,?,'open',0.0,0.0,?,?,'{}')";
    public const string InsertIncidentKey = "INSERT INTO incident_keys(device_id,correlation_key,incident_id) VALUES(?,?,?)";
    public const string UpdateIncident = "UPDATE incidents SET status=?, severity=?, confidence=?, updated_ms=?, reason_json=? WHERE incident_id=?";
    public const string SetIncidentTarget = "UPDATE incident_keys SET target_kind=?, target_key=?, target_sha256=? WHERE incident_id=?";
    public const string SelectIncidents = "SELECT i.incident_id,i.device_id,k.correlation_key,i.status,i.severity,i.confidence,i.opened_ms,i.updated_ms,i.reason_json,k.target_kind,k.target_key,k.target_sha256 FROM incidents i JOIN incident_keys k ON k.incident_id=i.incident_id";

    public const string InsertEvidence = "INSERT OR IGNORE INTO evidence_records(evidence_id,incident_id,source_event_seq,device_id,subject_key,evidence_family,capture_channel,producer_id,observed_ms,trust_status,confidence) VALUES(?,?,?,?,?,?,?,?,?,?,?)";
    public const string InsertEvidenceRoot = "INSERT OR IGNORE INTO evidence_roots(evidence_id,root_event_id) VALUES(?,?)";
    public const string InsertDerivation = "INSERT OR IGNORE INTO evidence_derivations(child_evidence_id,parent_evidence_id) VALUES(?,?)";
    public const string ParentsOf = "SELECT parent_evidence_id FROM evidence_derivations WHERE child_evidence_id=?";
    public const string RootsOf = "SELECT root_event_id FROM evidence_roots WHERE evidence_id=?";
    public const string EvidenceByIncident = "SELECT evidence_id,incident_id,device_id,subject_key,evidence_family,capture_channel,producer_id,observed_ms,trust_status,confidence FROM evidence_records WHERE incident_id=? ORDER BY observed_ms,evidence_id";
    public const string InsertHypothesis = "INSERT OR REPLACE INTO attack_hypotheses(hypothesis_id,incident_id,generated_ms,hypothesis_kind,status,explanation_json,evidence_root_count) VALUES(?,?,?,?,'hypothesis',?,?)";
    public const string LatestHypothesis = "SELECT explanation_json FROM attack_hypotheses WHERE incident_id=? ORDER BY generated_ms DESC LIMIT 1";

    public const string InsertDecision = "INSERT INTO policy_decisions(decision_id,incident_id,policy_id,decision_ms,action_type,outcome,reason_code,evidence_json) VALUES(?,?,NULL,?,?,?,?,?)";
    public const string InsertDecisionEvidence = "INSERT OR IGNORE INTO policy_decision_evidence(decision_id,evidence_id) VALUES(?,?)";
    public const string LatestDecision = "SELECT reason_code,action_type,decision_ms FROM policy_decisions WHERE incident_id=? ORDER BY decision_ms DESC, rowid DESC LIMIT 1";
    public const string UpsertContainment = "INSERT INTO containment_actions(action_id,idempotency_key,decision_id,device_id,action_type,target_type,target_key,precondition_json,state,created_ms,updated_ms,expires_ms,rollback_token,broker_receipt_json) VALUES(?,?,?,?,?,?,?,'{\"simulated\":true}',?,?,?,?,?,?) ON CONFLICT(idempotency_key) DO UPDATE SET state=excluded.state, updated_ms=excluded.updated_ms, broker_receipt_json=excluded.broker_receipt_json";
    public const string ContainmentByIncident = "SELECT a.action_id,a.action_type,a.target_key,a.state,a.expires_ms,a.rollback_token,a.created_ms FROM containment_actions a JOIN policy_decisions d ON d.decision_id=a.decision_id WHERE d.incident_id=? ORDER BY a.created_ms";

    public const string ExpireContainment = "UPDATE containment_actions SET state='expired', updated_ms=? WHERE state='executed' AND expires_ms IS NOT NULL AND expires_ms<=?";
    public const string ReopenUncontained = "UPDATE incidents SET status='investigating', updated_ms=? WHERE status='contained' AND NOT EXISTS (SELECT 1 FROM containment_actions a JOIN policy_decisions d ON d.decision_id=a.decision_id WHERE d.incident_id=incidents.incident_id AND a.state='executed')";
    public const string RollbackContainment = "UPDATE containment_actions SET state='rolled_back', updated_ms=? WHERE action_id=?";
    public const string ResolveByAction = "UPDATE incidents SET status='resolved', updated_ms=? WHERE incident_id=(SELECT d.incident_id FROM containment_actions a JOIN policy_decisions d ON d.decision_id=a.decision_id WHERE a.action_id=?)";

    public const string UpsertCanary = "INSERT INTO canary_manifest(canary_id,device_id,decoy_kind,location,file_identity_key,sha256,size_bytes,status,updated_ms) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(canary_id) DO UPDATE SET file_identity_key=excluded.file_identity_key, sha256=excluded.sha256, size_bytes=excluded.size_bytes, status=excluded.status, updated_ms=excluded.updated_ms";
    public const string ListCanaries = "SELECT canary_id,device_id,decoy_kind,location,file_identity_key,sha256,size_bytes,status FROM canary_manifest WHERE device_id=? ORDER BY location";
    public const string MarkCanary = "UPDATE canary_manifest SET status=?, updated_ms=? WHERE canary_id=?";

    public const string GetLadder = "SELECT rung,entered_ms,expires_ms FROM isolation_ladder WHERE device_id=? AND subject_key=?";
    public const string UpsertLadder = "INSERT INTO isolation_ladder(device_id,subject_key,rung,entered_ms,expires_ms,decision_id,simulated) VALUES(?,?,?,?,?,?,1) ON CONFLICT(device_id,subject_key) DO UPDATE SET rung=excluded.rung, entered_ms=excluded.entered_ms, expires_ms=excluded.expires_ms, decision_id=excluded.decision_id";
    public const string ListLadder = "SELECT subject_key,rung,entered_ms,expires_ms FROM isolation_ladder WHERE device_id=? ORDER BY rung DESC, entered_ms DESC";

    public const string UpsertAxis = "INSERT INTO axis_coverage(device_id,axis,capture_channel,status,updated_ms) VALUES(?,?,?,?,?) ON CONFLICT(device_id,axis) DO UPDATE SET capture_channel=excluded.capture_channel, status=excluded.status, updated_ms=excluded.updated_ms";
    public const string ListAxes = "SELECT axis,capture_channel,status FROM axis_coverage WHERE device_id=? ORDER BY axis";

    public const string BundleVersion = "SELECT version FROM bundle_state WHERE bundle_type=?";
    public const string UpsertBundle = "INSERT INTO bundle_state(bundle_type,bundle_id,version,sha256,accepted_ms,expires_ms) VALUES(?,?,?,?,?,?) ON CONFLICT(bundle_type) DO UPDATE SET bundle_id=excluded.bundle_id, version=excluded.version, sha256=excluded.sha256, accepted_ms=excluded.accepted_ms, expires_ms=excluded.expires_ms WHERE excluded.version>=bundle_state.version";
    public const string ListBundles = "SELECT bundle_type,bundle_id,version,sha256,expires_ms FROM bundle_state ORDER BY bundle_type";
    public const string UpsertIndicator = "INSERT INTO malicious_file_indicators(indicator_id,sha256,bundle_id,bundle_signature_ref,verified_ms,valid_until_ms,verification_status) VALUES(?,?,?,?,?,?,?) ON CONFLICT(indicator_id) DO UPDATE SET bundle_id=excluded.bundle_id, bundle_signature_ref=excluded.bundle_signature_ref, verified_ms=excluded.verified_ms, valid_until_ms=excluded.valid_until_ms, verification_status=excluded.verification_status";
    public const string IndicatorsBySha = "SELECT indicator_id,sha256,bundle_id,valid_until_ms,verification_status FROM malicious_file_indicators WHERE sha256=?";

    public const string UpsertCollector = "INSERT INTO collector_health(collector_id,capture_channel,last_seq,last_seen_ms,lost_events,rejected_events,status) VALUES(?,?,?,?,?,?,?) ON CONFLICT(collector_id) DO UPDATE SET capture_channel=excluded.capture_channel, last_seq=excluded.last_seq, last_seen_ms=excluded.last_seen_ms, lost_events=excluded.lost_events, rejected_events=excluded.rejected_events, status=excluded.status";
    public const string ListCollectors = "SELECT collector_id,capture_channel,last_seq,last_seen_ms,lost_events,rejected_events,status FROM collector_health ORDER BY collector_id";
    public const string UpsertHeartbeat = "INSERT INTO agent_heartbeats(agent_id,last_seen_ms,last_event_seq,health_status,details_json) VALUES(?,?,?,?,?) ON CONFLICT(agent_id) DO UPDATE SET last_seen_ms=excluded.last_seen_ms, last_event_seq=excluded.last_event_seq, health_status=excluded.health_status, details_json=excluded.details_json";
    public const string ListHeartbeats = "SELECT agent_id,last_seen_ms,last_event_seq,health_status,details_json FROM agent_heartbeats ORDER BY agent_id";

    public const string InsertHashFirstSeen = "INSERT OR IGNORE INTO hash_first_seen(device_id,sha256,first_seen_ms) VALUES(?,?,?)";
    public const string HashFirstSeen = "SELECT first_seen_ms FROM hash_first_seen WHERE device_id=? AND sha256=?";
    public const string InsertBaseline = "INSERT OR IGNORE INTO baseline_state(device_id,baseline_started_ms) VALUES(?,?)";
    public const string GetBaseline = "SELECT baseline_started_ms FROM baseline_state WHERE device_id=?";
    public const string InsertFeatureWindow = "INSERT OR IGNORE INTO feature_windows(feature_window_id,device_id,process_key,started_ms,ended_ms,feature_schema,feature_json,coverage,model_id,anomaly_ratio) VALUES(?,?,?,?,?,?,?,?,NULL,?)";

    // ---- Event fabric (db/004_event_fabric.sql) ----
    public const string EnsureDeviceSequence = "INSERT OR IGNORE INTO device_sequences(device_id,last_seq) VALUES(?,0)";
    public const string BumpDeviceSequence = "UPDATE device_sequences SET last_seq=last_seq+1 WHERE device_id=?";
    public const string GetDeviceSequence = "SELECT last_seq FROM device_sequences WHERE device_id=?";
    public const string FindProcessStart = "SELECT e.event_id,v.trace_id FROM security_events e LEFT JOIN event_envelopes v ON v.event_seq=e.event_seq WHERE e.event_type='process.start' AND e.device_id=? AND e.subject_key=? ORDER BY e.event_seq LIMIT 1";
    public const string InsertEnvelope = "INSERT OR IGNORE INTO event_envelopes(event_seq,device_seq,producer_id,trace_id,causation_id,correlation_id,idempotency_key,schema_version,priority_class,collection_ms,envelope_sha256) VALUES(?,?,?,?,?,?,?,?,?,?,?)";
    public const string AddCoalesced = "UPDATE event_envelopes SET coalesced_count=coalesced_count+? WHERE event_seq=?";
    public const string InsertTrustBoundary = "INSERT INTO trust_boundary_events(record_id,device_id,device_seq,window_start_ms,recorded_ms,code,collector_id,claimed_channel,claimed_kind,claimed_device,detail,count,merged,envelope_sha256) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)";
    public const string FindMergedTrustBoundary = "SELECT record_id,device_seq,count,recorded_ms FROM trust_boundary_events WHERE window_start_ms=? AND collector_id=? AND code=? AND merged=1 LIMIT 1";
    public const string UpdateMergedTrustBoundary = "UPDATE trust_boundary_events SET count=?, envelope_sha256=? WHERE record_id=? AND merged=1";
    public const string BumpIntakeAdmitted = "INSERT INTO intake_counters(window_start_ms,priority_class,admitted) VALUES(?,?,?) ON CONFLICT(window_start_ms,priority_class) DO UPDATE SET admitted=admitted+excluded.admitted";
    public const string BumpIntakeCoalesced = "INSERT INTO intake_counters(window_start_ms,priority_class,coalesced) VALUES(?,?,?) ON CONFLICT(window_start_ms,priority_class) DO UPDATE SET coalesced=coalesced+excluded.coalesced";
    public const string BumpIntakeSampled = "INSERT INTO intake_counters(window_start_ms,priority_class,sampled_out) VALUES(?,?,?) ON CONFLICT(window_start_ms,priority_class) DO UPDATE SET sampled_out=sampled_out+excluded.sampled_out";
    public const string BumpIntakeOverBudget = "INSERT INTO intake_counters(window_start_ms,priority_class,over_budget) VALUES(?,?,?) ON CONFLICT(window_start_ms,priority_class) DO UPDATE SET over_budget=over_budget+excluded.over_budget";
    public const string BumpIntakeRejected = "INSERT INTO intake_counters(window_start_ms,priority_class,rejected_overload) VALUES(?,?,?) ON CONFLICT(window_start_ms,priority_class) DO UPDATE SET rejected_overload=rejected_overload+excluded.rejected_overload";
    public const string BumpIntakeMerged = "INSERT INTO intake_counters(window_start_ms,priority_class,merged_records) VALUES(?,?,?) ON CONFLICT(window_start_ms,priority_class) DO UPDATE SET merged_records=merged_records+excluded.merged_records";
    public const string IntakeTotals = "SELECT priority_class,SUM(admitted),SUM(coalesced),SUM(sampled_out),SUM(over_budget),SUM(rejected_overload),SUM(merged_records) FROM intake_counters GROUP BY priority_class ORDER BY priority_class";
    public const string TrustBoundaryTotals = "SELECT COUNT(*),SUM(count),SUM(merged) FROM trust_boundary_events";
    public const string ListTrustBoundary = "SELECT record_id,device_seq,recorded_ms,code,collector_id,claimed_channel,claimed_kind,claimed_device,detail,count,merged,envelope_sha256 FROM trust_boundary_events ORDER BY record_seq LIMIT ?";
    public const string ListEnvelopes = "SELECT e.event_seq,e.event_id,e.event_type,e.device_id,e.observed_ms,e.subject_key,e.payload_json,v.device_seq,v.producer_id,v.trace_id,v.causation_id,v.correlation_id,v.idempotency_key,v.schema_version,v.priority_class,v.collection_ms,v.coalesced_count,v.envelope_sha256 FROM security_events e JOIN event_envelopes v ON v.event_seq=e.event_seq ORDER BY e.event_seq LIMIT ?";
    // Peer devices, record only (slice B2, Method Addenda item 8). No agent stage reads these tables.
    public const string InsertPeerDevice = "INSERT INTO peer_devices(device_id,registered_ms,key_label) VALUES(?,?,'simulation') ON CONFLICT(device_id) DO NOTHING";
    public const string PeerSeqExists = "SELECT 1 FROM peer_events WHERE device_id=? AND device_seq=?";
    public const string PeerKeyHolder = "SELECT device_id,device_seq FROM peer_events WHERE idempotency_key=?";
    public const string PeerHighestSeq = "SELECT COALESCE(MAX(device_seq),0) FROM peer_events WHERE device_id=?";
    public const string PeerClockWindow = "SELECT collection_ms-event_time_ms FROM peer_events WHERE device_id=? AND late=0 ORDER BY received_order DESC LIMIT ?";
    public const string PeerNextOrder = "SELECT COALESCE(MAX(received_order),0)+1 FROM peer_events";
    public const string PeerEventTime = "SELECT device_id,event_time_ms,clock_offset_ms,uncertainty_ms FROM peer_events WHERE event_id=? ORDER BY received_order LIMIT 1";
    public const string LocalEventTime = "SELECT device_id,observed_ms FROM security_events WHERE event_id=?";
    public const string InsertPeerEvent = "INSERT INTO peer_events(device_id,device_seq,event_id,event_type,producer_id,trace_id,causation_id,correlation_id,idempotency_key,event_time_ms,collection_ms,received_order,priority_class,late,late_reason,order_uncertain,clock_offset_ms,uncertainty_ms,payload_json,envelope_sha256) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)";
    public const string InsertPeerGap = "INSERT INTO peer_gaps(device_id,from_seq,to_seq,opened_ms,deadline_ms,status) VALUES(?,?,?,?,?,'open')";
    public const string PeerGapFor = "SELECT gap_id,status FROM peer_gaps WHERE device_id=? AND from_seq<=? AND to_seq>=? LIMIT 1";
    public const string FillPeerGap = "UPDATE peer_gaps SET filled=filled+1, status=CASE WHEN filled+1>=to_seq-from_seq+1 THEN 'reconciled' ELSE status END, closed_ms=CASE WHEN filled+1>=to_seq-from_seq+1 THEN ? ELSE closed_ms END WHERE gap_id=? AND status='open'";
    public const string FillPeerGapLate = "UPDATE peer_gaps SET filled_late=filled_late+1 WHERE gap_id=?";
    public const string ExpirePeerGaps = "UPDATE peer_gaps SET status='unreconciled', closed_ms=? WHERE status='open' AND deadline_ms<?";
    public const string ListPeerEvents = "SELECT received_order,device_id,device_seq,event_id,event_type,producer_id,trace_id,causation_id,correlation_id,idempotency_key,event_time_ms,collection_ms,priority_class,late,late_reason,order_uncertain,clock_offset_ms,uncertainty_ms,payload_json,envelope_sha256 FROM peer_events ORDER BY received_order LIMIT ?";
    public const string ListPeerGaps = "SELECT gap_id,device_id,from_seq,to_seq,opened_ms,deadline_ms,status,filled,filled_late,closed_ms FROM peer_gaps ORDER BY gap_id";
    public const string PeerSummaries = "SELECT d.device_id,(SELECT COUNT(*) FROM peer_events e WHERE e.device_id=d.device_id),(SELECT COUNT(*) FROM peer_events e WHERE e.device_id=d.device_id AND e.late=1),(SELECT COUNT(*) FROM peer_events e WHERE e.device_id=d.device_id AND e.order_uncertain=1),(SELECT COALESCE(MAX(device_seq),0) FROM peer_events e WHERE e.device_id=d.device_id),(SELECT clock_offset_ms FROM peer_events e WHERE e.device_id=d.device_id ORDER BY e.received_order DESC LIMIT 1),(SELECT uncertainty_ms FROM peer_events e WHERE e.device_id=d.device_id ORDER BY e.received_order DESC LIMIT 1),(SELECT COALESCE(SUM(t.count),0) FROM trust_boundary_events t WHERE t.collector_id='peer:'||d.device_id AND t.code='PEER_DUPLICATE'),(SELECT COALESCE(SUM(t.count),0) FROM trust_boundary_events t WHERE t.collector_id='peer:'||d.device_id),(SELECT COUNT(*) FROM peer_gaps g WHERE g.device_id=d.device_id AND g.status='open'),(SELECT COUNT(*) FROM peer_gaps g WHERE g.device_id=d.device_id AND g.status='reconciled'),(SELECT COUNT(*) FROM peer_gaps g WHERE g.device_id=d.device_id AND g.status='unreconciled') FROM peer_devices d ORDER BY d.device_id";
}
