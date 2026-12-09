//! Interaction Model: every message round-trips through its codec, timed interactions only
//! happen inside an open window, chunked reports assemble under hard caps, and a stale data
//! version never regresses cached state.

use core::num::NonZeroU16;

use totem_matter::clock::Instant;
use totem_matter::im::{
    ApplyOutcome, AssembledReport, Assembly, AttributeCache, AttributeData, AttributeId,
    AttributePath, AttributeReport, AttributeStatus, ChunkLimits, ClusterId, ClusterPath,
    CommandData, CommandId, CommandPath, CommandStatus, ConcreteAttributePath, DataVersion,
    DataVersionFilter, EndpointId, EventId, EventPath, FieldError, ImError, ImOpcode, ImStatus,
    InvokeRequest, InvokeResponse, InvokeResponseItem, ListIndex, ReadRequest, ReportAssembler,
    ReportData, StatusIb, StatusResponse, SubscribeRequest, SubscribeResponse, SubscriptionId,
    TimedRequest, WriteRequest, WriteResponse, INTERACTION_MODEL_REVISION, REVISION_TAG,
};
use totem_matter::tlv::{TlvElement, TlvStructure, TlvTag, TlvValue};

fn path(endpoint: u16, cluster: u32, attribute: u32) -> ConcreteAttributePath {
    ConcreteAttributePath {
        endpoint: EndpointId::new(endpoint),
        cluster: ClusterId::new(cluster),
        attribute: AttributeId::new(attribute),
    }
}

fn data(p: ConcreteAttributePath, version: u32, value: TlvValue) -> AttributeData {
    AttributeData {
        data_version: Some(DataVersion::new(version)),
        path: p.into(),
        data: value,
    }
}

fn on_off() -> ConcreteAttributePath {
    path(1, 0x0006, 0x0000)
}

fn top(payload: &[u8]) -> TlvStructure {
    match TlvElement::decode(payload).unwrap().value {
        TlvValue::Structure(s) => s,
        other => panic!("not a structure: {other:?}"),
    }
}

#[test]
fn opcodes_round_trip() {
    for byte in 0x01..=0x0A {
        assert_eq!(ImOpcode::from_byte(byte).unwrap().byte(), byte);
    }
    assert_eq!(ImOpcode::from_byte(0x0B), None);
    assert_eq!(ImOpcode::from_byte(0x00), None);
}

#[test]
fn every_message_carries_the_interaction_model_revision() {
    let payload = StatusResponse::SUCCESS.encode();
    assert_eq!(
        top(&payload).get(TlvTag::Context(REVISION_TAG)),
        Some(&TlvValue::UInt(u64::from(INTERACTION_MODEL_REVISION)))
    );
}

#[test]
fn read_request_round_trips_with_wildcards_events_and_filters() {
    let request = ReadRequest {
        attribute_requests: vec![
            AttributePath::wildcard(),
            on_off().into(),
            AttributePath {
                endpoint: Some(EndpointId::new(0)),
                cluster: Some(ClusterId::new(0x001D)),
                ..AttributePath::default()
            },
        ],
        event_requests: vec![EventPath {
            endpoint: Some(EndpointId::new(1)),
            cluster: Some(ClusterId::new(0x0101)),
            event: Some(EventId::new(2)),
            is_urgent: Some(true),
            ..EventPath::default()
        }],
        fabric_filtered: true,
        data_version_filters: vec![DataVersionFilter {
            path: ClusterPath {
                endpoint: EndpointId::new(1),
                cluster: ClusterId::new(0x0006),
            },
            data_version: DataVersion::new(0xDEAD_BEEF),
        }],
    };
    let bytes = request.encode();
    assert_eq!(ReadRequest::decode(&bytes).unwrap(), request);
    // Paths travel as TLV lists.
    let s = top(&bytes);
    let TlvValue::Array(paths) = s.context(0).unwrap() else {
        panic!()
    };
    assert!(matches!(paths[1], TlvValue::List(_)));
}

#[test]
fn paths_are_parsed_strictly() {
    let with_path = |p: TlvValue| {
        let s = TlvStructure::new()
            .with_context(0, TlvValue::Array(vec![p]))
            .unwrap()
            .with_context(3, TlvValue::Bool(false))
            .unwrap();
        TlvElement::anonymous(TlvValue::Structure(s)).to_bytes()
    };
    // A structure where a list belongs.
    let as_struct = TlvStructure::new()
        .with_context(2, TlvValue::UInt(1))
        .unwrap();
    assert_eq!(
        ReadRequest::decode(&with_path(TlvValue::Structure(as_struct))).unwrap_err(),
        ImError::Field(FieldError::Invalid(0))
    );
    // Tag compression is refused rather than guessed at.
    let compressed = TlvValue::List(vec![TlvElement::new(
        TlvTag::Context(0),
        TlvValue::Bool(true),
    )]);
    assert_eq!(
        ReadRequest::decode(&with_path(compressed)).unwrap_err(),
        ImError::TagCompression
    );
    // A repeated member.
    let repeated = TlvValue::List(vec![
        TlvElement::new(TlvTag::Context(2), TlvValue::UInt(1)),
        TlvElement::new(TlvTag::Context(2), TlvValue::UInt(2)),
    ]);
    assert!(ReadRequest::decode(&with_path(repeated)).is_err());
    // An endpoint that does not fit 16 bits.
    let wide = TlvValue::List(vec![TlvElement::new(
        TlvTag::Context(2),
        TlvValue::UInt(70_000),
    )]);
    assert_eq!(
        ReadRequest::decode(&with_path(wide)).unwrap_err(),
        ImError::Field(FieldError::Invalid(2))
    );
    // Missing the required fabric-filtered flag.
    let s = TlvStructure::new()
        .with_context(0, TlvValue::Array(vec![]))
        .unwrap();
    assert_eq!(
        ReadRequest::decode(&TlvElement::anonymous(TlvValue::Structure(s)).to_bytes()).unwrap_err(),
        ImError::Field(FieldError::Missing(3))
    );
    // Not TLV at all.
    assert!(matches!(
        ReadRequest::decode(&[0x15]),
        Err(ImError::Field(FieldError::Tlv(_)))
    ));
}

#[test]
fn subscribe_round_trips_and_refuses_an_inverted_interval() {
    let request = SubscribeRequest {
        keep_subscriptions: false,
        min_interval_floor_s: 1,
        max_interval_ceiling_s: 60,
        attribute_requests: vec![AttributePath::wildcard()],
        event_requests: vec![],
        fabric_filtered: true,
        data_version_filters: vec![],
    };
    let bytes = request.encode().unwrap();
    assert_eq!(SubscribeRequest::decode(&bytes).unwrap(), request);

    let inverted = SubscribeRequest {
        min_interval_floor_s: 61,
        ..request.clone()
    };
    assert_eq!(inverted.encode().unwrap_err(), ImError::IntervalOrder);
    let mut s = top(&bytes);
    s = TlvStructure::from_members(
        s.members()
            .iter()
            .map(|m| {
                if m.tag == TlvTag::Context(1) {
                    TlvElement::new(m.tag, TlvValue::UInt(120))
                } else {
                    m.clone()
                }
            })
            .collect(),
    )
    .unwrap();
    assert_eq!(
        SubscribeRequest::decode(&TlvElement::anonymous(TlvValue::Structure(s)).to_bytes())
            .unwrap_err(),
        ImError::IntervalOrder
    );

    let response = SubscribeResponse {
        subscription_id: SubscriptionId::new(0x1234_5678),
        max_interval_s: 60,
    };
    assert_eq!(
        SubscribeResponse::decode(&response.encode()).unwrap(),
        response
    );
}

#[test]
fn write_round_trips_and_needs_concrete_paths() {
    let label = data(path(0, 0x0028, 0x0005), 3, TlvValue::Utf8("Kitchen".into()));
    let request = WriteRequest::new(vec![label.clone()]).unwrap();
    assert!(!request.is_timed());
    let decoded = WriteRequest::decode(&request.encode()).unwrap();
    assert_eq!(decoded, request);
    assert_eq!(decoded.writes(), &[label]);

    let wildcard = AttributeData {
        data_version: None,
        path: AttributePath::wildcard(),
        data: TlvValue::Bool(true),
    };
    assert_eq!(
        WriteRequest::new(vec![wildcard]).unwrap_err(),
        ImError::WildcardPath
    );

    let response = WriteResponse {
        write_responses: vec![
            AttributeStatus {
                path: path(0, 0x0028, 0x0005).into(),
                status: StatusIb::SUCCESS,
            },
            AttributeStatus {
                path: path(0, 0x0028, 0x0001).into(),
                status: StatusIb {
                    status: ImStatus::UNSUPPORTED_WRITE,
                    cluster_status: None,
                },
            },
        ],
    };
    let decoded = WriteResponse::decode(&response.encode()).unwrap();
    assert_eq!(decoded, response);
    assert!(!decoded.all_succeeded());
}

fn toggle() -> CommandData {
    CommandData {
        path: CommandPath {
            endpoint: EndpointId::new(1),
            cluster: ClusterId::new(0x0006),
            command: CommandId::new(0x02),
        },
        fields: Some(TlvStructure::new()),
        command_ref: None,
    }
}

#[test]
fn invoke_round_trips_with_command_and_status_responses() {
    let request = InvokeRequest::new(vec![toggle()]).unwrap();
    assert!(!request.is_timed());
    assert_eq!(InvokeRequest::decode(&request.encode()).unwrap(), request);

    let response = InvokeResponse {
        suppress_response: false,
        invoke_responses: vec![
            InvokeResponseItem::Status(CommandStatus {
                path: toggle().path,
                status: StatusIb::SUCCESS,
                command_ref: Some(1),
            }),
            InvokeResponseItem::Command(CommandData {
                path: CommandPath {
                    endpoint: EndpointId::new(0),
                    cluster: ClusterId::new(0x0030),
                    command: CommandId::new(0x01),
                },
                fields: Some(
                    TlvStructure::new()
                        .with_context(0, TlvValue::UInt(0))
                        .unwrap()
                        .with_context(1, TlvValue::Utf8(String::new()))
                        .unwrap(),
                ),
                command_ref: None,
            }),
        ],
        more_chunked_messages: false,
    };
    assert_eq!(
        InvokeResponse::decode(&response.encode()).unwrap(),
        response
    );

    // An InvokeResponseIB with both a command and a status is refused.
    let both = TlvStructure::new()
        .with_context(0, TlvValue::Structure(TlvStructure::new()))
        .unwrap()
        .with_context(1, TlvValue::Structure(TlvStructure::new()))
        .unwrap();
    let s = TlvStructure::new()
        .with_context(0, TlvValue::Bool(false))
        .unwrap()
        .with_context(1, TlvValue::Array(vec![TlvValue::Structure(both)]))
        .unwrap();
    assert_eq!(
        InvokeResponse::decode(&TlvElement::anonymous(TlvValue::Structure(s)).to_bytes())
            .unwrap_err(),
        ImError::AmbiguousEntry(1)
    );
}

#[test]
fn a_timed_invoke_only_exists_inside_an_accepted_window() {
    let timeout = NonZeroU16::new(500).unwrap();
    let t0 = Instant::from_millis(1_000);
    let (pending, request) = TimedRequest::start(timeout, t0);
    assert_eq!(TimedRequest::decode(&request.encode()).unwrap(), request);

    let ok = StatusResponse::SUCCESS.encode();
    let window = pending
        .on_status_response(&ok, Instant::from_millis(1_200))
        .unwrap();
    assert_eq!(window.deadline(), Instant::from_millis(1_500));
    let invoke = window
        .invoke(vec![toggle()], Instant::from_millis(1_499))
        .unwrap();
    assert!(invoke.is_timed());
    assert!(InvokeRequest::decode(&invoke.encode()).unwrap().is_timed());

    // The window closes on the caller's clock.
    let window = pending
        .on_status_response(&ok, Instant::from_millis(1_100))
        .unwrap();
    assert_eq!(
        window
            .invoke(vec![toggle()], Instant::from_millis(1_500))
            .unwrap_err(),
        ImError::TimedWindowExpired
    );
    assert_eq!(
        pending
            .on_status_response(&ok, Instant::from_millis(1_500))
            .unwrap_err(),
        ImError::TimedWindowExpired
    );

    // A refused timed request yields no window.
    let busy = StatusResponse {
        status: ImStatus::BUSY,
    }
    .encode();
    assert_eq!(
        pending.on_status_response(&busy, t0).unwrap_err(),
        ImError::TimedRequestRefused(0x9C)
    );

    // Timed writes come from the same window.
    let window = pending.on_status_response(&ok, t0).unwrap();
    let write = window
        .write(vec![data(on_off(), 1, TlvValue::Bool(true))], t0)
        .unwrap();
    assert!(write.is_timed());
}

#[test]
fn timed_commands_cannot_be_submitted_through_untimed_invoke_paths() {
    use totem_matter::clusters::administrator_commissioning::RevokeCommissioning;
    use totem_matter::clusters::door_lock::{LockDoor, UnlockDoor};
    use totem_matter::clusters::on_off::On;
    use totem_matter::clusters::{ClusterCommand, TimedCommand, UntimedCommand};
    use totem_matter::im::UntimedCommandData;

    let ep = EndpointId::new(1);
    let lock = LockDoor::default().to_command_data(ep).unwrap();
    let unlock = UnlockDoor::default().to_command_data(ep).unwrap();
    let revoke = RevokeCommissioning.to_command_data(EndpointId::new(0)).unwrap();

    // Runtime IM boundary refuses timed-only commands in untimed InvokeRequest::new.
    assert_eq!(
        InvokeRequest::new(vec![lock.clone()]).unwrap_err(),
        ImError::TimedInteractionRequired(lock.path)
    );
    assert_eq!(
        InvokeRequest::new(vec![unlock.clone()]).unwrap_err(),
        ImError::TimedInteractionRequired(unlock.path)
    );
    assert_eq!(
        InvokeRequest::new(vec![revoke.clone()]).unwrap_err(),
        ImError::TimedInteractionRequired(revoke.path)
    );
    // Even mixed with an untimed command, the batch fails closed.
    let on = On.to_command_data(ep).unwrap();
    assert_eq!(
        InvokeRequest::new(vec![on, lock.clone()]).unwrap_err(),
        ImError::TimedInteractionRequired(lock.path)
    );
    assert_eq!(
        UntimedCommandData::try_from(lock.clone()).unwrap_err(),
        ImError::TimedInteractionRequired(lock.path)
    );

    // Compile-time UntimedCommand builds an untimed InvokeRequest cleanly.
    let untimed_on = On.to_untimed_command_data(ep).unwrap();
    let untimed_req = InvokeRequest::untimed(vec![untimed_on]);
    assert!(!untimed_req.is_timed());

    // Compile-time TimedCommand travels through TimedRequest -> TimedWindow::invoke_timed.
    let timed_lock = LockDoor::default().to_timed_command_data(ep).unwrap();
    let timeout = NonZeroU16::new(500).unwrap();
    let t0 = Instant::from_millis(1_000);
    let (pending, _timed_req) = TimedRequest::start(timeout, t0);
    let window = pending
        .on_status_response(&StatusResponse::SUCCESS.encode(), t0)
        .unwrap();
    let timed_invoke = window.invoke_timed(vec![timed_lock], t0).unwrap();
    assert!(timed_invoke.is_timed());
}

#[test]
fn a_zero_timed_request_timeout_is_refused() {
    let s = TlvStructure::new()
        .with_context(0, TlvValue::UInt(0))
        .unwrap();
    assert_eq!(
        TimedRequest::decode(&TlvElement::anonymous(TlvValue::Structure(s)).to_bytes())
            .unwrap_err(),
        ImError::Field(FieldError::Invalid(0))
    );
}

fn parts_list() -> ConcreteAttributePath {
    path(0, 0x001D, 0x0003)
}

fn append(p: ConcreteAttributePath, version: u32, item: TlvValue) -> AttributeReport {
    let mut path: AttributePath = p.into();
    path.list_index = Some(ListIndex::Append);
    AttributeReport::Data(AttributeData {
        data_version: Some(DataVersion::new(version)),
        path,
        data: item,
    })
}

fn chunk(subscription: Option<u32>, reports: Vec<AttributeReport>, more: bool) -> ReportData {
    ReportData {
        subscription_id: subscription.map(SubscriptionId::new),
        attribute_reports: reports,
        event_reports: vec![],
        more_chunked_messages: more,
        suppress_response: false,
    }
}

fn assemble(limits: ChunkLimits, chunks: Vec<ReportData>) -> Result<AssembledReport, ImError> {
    let mut assembler = ReportAssembler::new(limits);
    for c in chunks {
        // Each chunk travels through its codec, as it would on the wire.
        let c = ReportData::decode(&c.encode())?;
        assert!(c.needs_status_response());
        match assembler.push(c)? {
            Assembly::More(next) => assembler = next,
            Assembly::Complete(report) => return Ok(report),
        }
    }
    panic!("report never completed")
}

#[test]
fn a_chunked_report_assembles_lists_split_across_chunks() {
    let chunks = vec![
        chunk(
            Some(7),
            vec![
                AttributeReport::Data(data(on_off(), 4, TlvValue::Bool(true))),
                AttributeReport::Data(data(parts_list(), 9, TlvValue::Array(vec![]))),
                append(parts_list(), 9, TlvValue::UInt(1)),
            ],
            true,
        ),
        chunk(
            Some(7),
            vec![
                append(parts_list(), 9, TlvValue::UInt(2)),
                AttributeReport::Status(AttributeStatus {
                    path: path(2, 0x0008, 0).into(),
                    status: StatusIb {
                        status: ImStatus::UNSUPPORTED_ENDPOINT,
                        cluster_status: None,
                    },
                }),
            ],
            true,
        ),
        chunk(
            Some(7),
            vec![append(parts_list(), 9, TlvValue::UInt(3))],
            false,
        ),
    ];
    let report = assemble(ChunkLimits::default(), chunks).unwrap();
    assert_eq!(report.chunks, 3);
    assert_eq!(report.subscription_id, Some(SubscriptionId::new(7)));
    assert_eq!(report.attribute_reports.len(), 3);
    let AttributeReport::Data(parts) = &report.attribute_reports[1] else {
        panic!()
    };
    assert_eq!(
        parts.data,
        TlvValue::Array(vec![
            TlvValue::UInt(1),
            TlvValue::UInt(2),
            TlvValue::UInt(3)
        ])
    );

    let mut cache = AttributeCache::new();
    let outcomes = cache.apply_report(&report);
    assert_eq!(outcomes.len(), 2);
    assert!(outcomes
        .iter()
        .all(|(_, o)| *o == Ok(ApplyOutcome::Applied)));
    assert_eq!(cache.get(on_off()), Some(&TlvValue::Bool(true)));
    assert_eq!(
        cache.get(parts_list()),
        Some(&TlvValue::Array(vec![
            TlvValue::UInt(1),
            TlvValue::UInt(2),
            TlvValue::UInt(3)
        ]))
    );
}

#[test]
fn a_peer_that_never_stops_chunking_is_cut_off_at_the_chunk_cap() {
    let limits = ChunkLimits {
        max_chunks: 8,
        max_items: 1_000,
    };
    let mut assembler = ReportAssembler::new(limits);
    let mut accepted = 0;
    let error = loop {
        let c = chunk(
            None,
            vec![AttributeReport::Data(data(
                on_off(),
                1,
                TlvValue::Bool(true),
            ))],
            true,
        );
        match assembler.push(c) {
            Ok(Assembly::More(next)) => {
                accepted += 1;
                assembler = next;
            }
            Ok(Assembly::Complete(_)) => panic!("more_chunked_messages was set"),
            Err(e) => break e,
        }
    };
    assert_eq!(accepted, 8);
    assert_eq!(error, ImError::TooManyChunks(8));
}

#[test]
fn a_report_with_too_many_items_is_refused() {
    let limits = ChunkLimits {
        max_chunks: 64,
        max_items: 5,
    };
    // A huge list delivered as one append per item counts every item.
    let mut reports = vec![AttributeReport::Data(data(
        parts_list(),
        1,
        TlvValue::Array(vec![]),
    ))];
    reports.extend((0..10).map(|i| append(parts_list(), 1, TlvValue::UInt(i))));
    assert_eq!(
        assemble(limits, vec![chunk(None, reports, false)]).unwrap_err(),
        ImError::TooManyAttributes(5)
    );
}

#[test]
fn malformed_chunk_sequences_are_refused() {
    // Subscription id changes mid-report.
    let err = assemble(
        ChunkLimits::default(),
        vec![chunk(Some(1), vec![], true), chunk(Some(2), vec![], false)],
    )
    .unwrap_err();
    assert_eq!(err, ImError::SubscriptionMismatch);

    // A list item with no list before it.
    let err = assemble(
        ChunkLimits::default(),
        vec![chunk(
            None,
            vec![append(parts_list(), 1, TlvValue::UInt(1))],
            false,
        )],
    )
    .unwrap_err();
    assert_eq!(err, ImError::OrphanListItem);

    // A wildcard path in a report.
    let wildcard = AttributeReport::Data(AttributeData {
        data_version: Some(DataVersion::new(1)),
        path: AttributePath::wildcard(),
        data: TlvValue::Bool(true),
    });
    let err = assemble(
        ChunkLimits::default(),
        vec![chunk(None, vec![wildcard], false)],
    )
    .unwrap_err();
    assert_eq!(err, ImError::WildcardPath);

    // An AttributeReportIB with neither status nor data.
    let s = TlvStructure::new()
        .with_context(
            1,
            TlvValue::Array(vec![TlvValue::Structure(TlvStructure::new())]),
        )
        .unwrap();
    assert_eq!(
        ReportData::decode(&TlvElement::anonymous(TlvValue::Structure(s)).to_bytes()).unwrap_err(),
        ImError::AmbiguousEntry(1)
    );
}

#[test]
fn a_stale_data_version_never_regresses_state() {
    let mut cache = AttributeCache::new();
    assert_eq!(
        cache.apply(&data(on_off(), 10, TlvValue::Bool(true))),
        Ok(ApplyOutcome::Applied)
    );
    // A late report from before the change.
    assert_eq!(
        cache.apply(&data(on_off(), 9, TlvValue::Bool(false))),
        Ok(ApplyOutcome::Stale {
            current: DataVersion::new(10),
            offered: DataVersion::new(9)
        })
    );
    assert_eq!(cache.get(on_off()), Some(&TlvValue::Bool(true)));
    // The stale guard is per cluster instance: another attribute of the same cluster at an
    // older version is refused too.
    let on_time = path(1, 0x0006, 0x4001);
    assert!(matches!(
        cache.apply(&data(on_time, 3, TlvValue::UInt(5))),
        Ok(ApplyOutcome::Stale { .. })
    ));
    assert_eq!(cache.get(on_time), None);
    // Same version (another attribute of the same snapshot) and newer versions apply.
    assert_eq!(
        cache.apply(&data(on_time, 10, TlvValue::UInt(5))),
        Ok(ApplyOutcome::Applied)
    );
    assert_eq!(
        cache.apply(&data(on_off(), 11, TlvValue::Bool(false))),
        Ok(ApplyOutcome::Applied)
    );
    assert_eq!(cache.get(on_off()), Some(&TlvValue::Bool(false)));

    // Data versions wrap: 0 follows u32::MAX.
    let level = path(1, 0x0008, 0);
    cache
        .apply(&data(level, u32::MAX, TlvValue::UInt(10)))
        .unwrap();
    assert_eq!(
        cache.apply(&data(level, 0, TlvValue::UInt(20))),
        Ok(ApplyOutcome::Applied)
    );
    assert!(matches!(
        cache.apply(&data(level, u32::MAX, TlvValue::UInt(10))),
        Ok(ApplyOutcome::Stale { .. })
    ));
    assert!(DataVersion::new(5).is_older_than(DataVersion::new(6)));
    assert!(!DataVersion::new(6).is_older_than(DataVersion::new(6)));

    // Values without a version or with a wildcard path are refused.
    let mut versionless = data(on_off(), 1, TlvValue::Bool(true));
    versionless.data_version = None;
    assert_eq!(cache.apply(&versionless), Err(ImError::MissingDataVersion));
}

#[test]
fn the_cache_turns_into_data_version_filters_for_a_cheap_resubscribe() {
    let mut cache = AttributeCache::new();
    cache
        .apply(&data(on_off(), 4, TlvValue::Bool(true)))
        .unwrap();
    cache
        .apply(&data(path(1, 0x0008, 0), 8, TlvValue::UInt(100)))
        .unwrap();
    let filters = cache.data_version_filters();
    assert_eq!(filters.len(), 2);
    assert_eq!(
        cache.data_version(ClusterPath {
            endpoint: EndpointId::new(1),
            cluster: ClusterId::new(0x0006)
        }),
        Some(DataVersion::new(4))
    );
    let request = SubscribeRequest {
        keep_subscriptions: false,
        min_interval_floor_s: 0,
        max_interval_ceiling_s: 30,
        attribute_requests: vec![AttributePath::wildcard()],
        event_requests: vec![],
        fabric_filtered: true,
        data_version_filters: filters.clone(),
    };
    let decoded = SubscribeRequest::decode(&request.encode().unwrap()).unwrap();
    assert_eq!(decoded.data_version_filters, filters);
}

#[test]
fn report_data_round_trips_with_flags_and_events() {
    let report = ReportData {
        subscription_id: Some(SubscriptionId::new(3)),
        attribute_reports: vec![AttributeReport::Data(data(
            on_off(),
            1,
            TlvValue::Bool(true),
        ))],
        event_reports: vec![TlvValue::Structure(TlvStructure::new())],
        more_chunked_messages: true,
        suppress_response: true,
    };
    let decoded = ReportData::decode(&report.encode()).unwrap();
    assert_eq!(decoded, report);
    assert!(!decoded.needs_status_response());
    assert_eq!(
        StatusResponse::decode(&StatusResponse::SUCCESS.encode()).unwrap(),
        StatusResponse::SUCCESS
    );
}
