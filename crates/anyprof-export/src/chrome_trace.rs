//! Chrome DevTools Performance trace (`Trace-*.json` / `.json.gz`) loader.
//!
//! Chrome DevTools saves Performance recordings in the Chrome Trace Event
//! Format, either as an object (`{"metadata": ..., "traceEvents": [...]}`) or a
//! bare JSON array (`[...]`), optionally gzip-compressed.
//!
//! Modern DevTools recordings carry two complementary streams on the same
//! monotonic microsecond clock:
//! - V8 sampling profiles emitted as `Profile` + `ProfileChunk` events (or
//!   legacy `CpuProfile` instant events), where chunks are often emitted by
//!   `v8:ProfEvntProc` and must be attributed back to `Profile`'s `(pid, tid)`.
//! - Instrumented Chromium/Blink timeline spans (`X` complete events and paired
//!   `B`/`E` begin/end events) such as `RunTask`, `EvaluateScript`,
//!   `FunctionCall`, `UpdateLayoutTree`, `Layout`, `Paint`, `CompositeLayers`,
//!   `ParseHTML`, `MinorGC`/`MajorGC`, and `blink.user_timing` measures.
//!
//! This module streams `traceEvents` without building a `serde_json::Value` DOM
//! (skipping large unused payloads such as base64 `Screenshot` snapshots with
//! `IgnoredAny`), merges V8 JS call stacks with Blink timeline spans on each
//! profiled thread without double-counting time, and falls back cleanly to pure
//! `X`/`B`/`E` traces when no V8 profiles are present.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::Read;

use anyprof_core::Runtime;
use serde::de::{
    self, Deserialize, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor,
};

use crate::error::Error;
use crate::symbol::split_runtime_prefix;
use crate::trace::{MAX_DEPTH, Trace, TrackKind, ViewFrame, WeightKind, brief};

/// Decompressed byte limit for streaming Chrome Performance traces (1 GiB).
///
/// Chrome traces are streamed element-by-element without buffering the full
/// JSON document or a `Value` DOM, so larger `.json.gz` captures stay bounded
/// in memory while still defending against zip bombs.
pub(crate) const MAX_STREAM_BYTES: u64 = 1024 * 1024 * 1024;

const NOT_CHROME_SENTINEL: &str = "__anyprof_not_chrome_trace__";
const MAX_BUFFERED_EVENTS: usize = 4_000_000;

/// Result of attempting to decode JSON as a Chrome Performance trace.
pub(crate) enum ChromeLoad {
    /// Successfully parsed as a Chrome Performance trace.
    Loaded(Box<Trace>),
    /// Valid JSON object that belongs to another format (e.g. `.cpuprofile` or speedscope).
    NotChromeTrace,
}

/// Whether `bytes` begins with a JSON array that can hold Chrome trace events
/// (`[{...}]` or `[]`), avoiding false positives on collapsed lines such as
/// `[node] main 1`.
pub(crate) fn looks_like_json_array(bytes: &[u8]) -> bool {
    let mut iter = bytes.iter().copied().skip_while(u8::is_ascii_whitespace);
    if iter.next() != Some(b'[') {
        return false;
    }
    matches!(
        iter.find(|byte| !byte.is_ascii_whitespace()),
        Some(b'{' | b']')
    )
}

/// Try to parse a Chrome Performance trace from an in-memory JSON slice.
pub(crate) fn try_load_slice(bytes: &[u8]) -> Result<ChromeLoad, Error> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    run_deserializer(&mut de)
}

/// Try to stream-parse a Chrome Performance trace from any [`Read`] source.
pub(crate) fn try_load_reader<R: Read>(reader: R) -> Result<ChromeLoad, Error> {
    let limited = LimitedRead::new(reader, MAX_STREAM_BYTES);
    let buffered = std::io::BufReader::with_capacity(64 * 1024, limited);
    let mut de = serde_json::Deserializer::from_reader(buffered);
    run_deserializer(&mut de)
}

fn run_deserializer<'de, D>(de: D) -> Result<ChromeLoad, Error>
where
    D: Deserializer<'de>,
    D::Error: fmt::Display,
{
    match TopLevelSeed.deserialize(de) {
        Ok(loaded) => Ok(loaded),
        Err(err) => {
            let text = err.to_string();
            if text.contains(NOT_CHROME_SENTINEL) {
                Ok(ChromeLoad::NotChromeTrace)
            } else if text.contains("exceeds 1 GiB limit") {
                Err(Error::invalid(
                    "chrome-trace",
                    "decompressed Chrome trace is larger than 1 GiB",
                ))
            } else {
                Err(Error::invalid(
                    "profile",
                    format!("invalid JSON: {}", brief(&err)),
                ))
            }
        }
    }
}

struct LimitedRead<R> {
    inner: R,
    remaining: u64,
}

impl<R> LimitedRead<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            remaining: limit,
        }
    }
}

impl<R: Read> Read for LimitedRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.remaining == 0 {
            let mut probe = [0_u8; 1];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "decompressed Chrome trace exceeds 1 GiB limit",
                )),
            };
        }
        let max = usize::try_from(self.remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let n = self.inner.read(&mut buf[..max])?;
        self.remaining = self.remaining.saturating_sub(n as u64);
        Ok(n)
    }
}

struct TopLevelSeed;

impl<'de> DeserializeSeed<'de> for TopLevelSeed {
    type Value = ChromeLoad;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(TopLevelVisitor)
    }
}

struct TopLevelVisitor;

impl<'de> Visitor<'de> for TopLevelVisitor {
    type Value = ChromeLoad;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a Chrome trace JSON object or array")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        let mut collector = Collector::default();
        collect_events(seq, &mut collector)?;
        collector
            .finish()
            .map(|trace| ChromeLoad::Loaded(Box::new(trace)))
            .map_err(de::Error::custom)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut collector = Collector::default();
        let mut saw_trace_events = false;

        while let Some(key) = map.next_key::<TopKey>()? {
            match key {
                TopKey::TraceEvents => {
                    saw_trace_events = true;
                    map.next_value_seed(TraceEventsSeed {
                        collector: &mut collector,
                    })?;
                }
                TopKey::OtherFormat if !saw_trace_events => {
                    return Err(de::Error::custom(NOT_CHROME_SENTINEL));
                }
                TopKey::OtherFormat | TopKey::Ignored => {
                    let _ = map.next_value::<IgnoredAny>()?;
                }
            }
        }

        if !saw_trace_events {
            return Ok(ChromeLoad::NotChromeTrace);
        }
        collector
            .finish()
            .map(|trace| ChromeLoad::Loaded(Box::new(trace)))
            .map_err(de::Error::custom)
    }
}

enum TopKey {
    TraceEvents,
    OtherFormat,
    Ignored,
}

impl<'de> Deserialize<'de> for TopKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KeyVisitor;
        impl Visitor<'_> for KeyVisitor {
            type Value = TopKey;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a top-level JSON key")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(match v {
                    "traceEvents" => TopKey::TraceEvents,
                    "nodes" | "profile" | "shared" | "profiles" => TopKey::OtherFormat,
                    _ => TopKey::Ignored,
                })
            }
        }
        deserializer.deserialize_str(KeyVisitor)
    }
}

struct TraceEventsSeed<'a> {
    collector: &'a mut Collector,
}

impl<'de> DeserializeSeed<'de> for TraceEventsSeed<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct EventsVisitor<'a> {
            collector: &'a mut Collector,
        }
        impl<'de> Visitor<'de> for EventsVisitor<'_> {
            type Value = ();
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a traceEvents array")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
                collect_events(seq, self.collector)
            }
        }
        deserializer.deserialize_seq(EventsVisitor {
            collector: self.collector,
        })
    }
}

fn collect_events<'de, A: SeqAccess<'de>>(
    mut seq: A,
    collector: &mut Collector,
) -> Result<(), A::Error> {
    while let Some(event) = seq.next_element::<RawEvent>()? {
        collector.push(event);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Compact typed deserialization for Chrome trace events
// ---------------------------------------------------------------------------

struct RawEvent {
    pid: i64,
    tid: i64,
    ts_ns: Option<i128>,
    dur_ns: Option<i128>,
    ph: Option<u8>,
    name: String,
    cat: String,
    id: Option<String>,
    id2: Option<String>,
    args: Option<RawArgs>,
}

impl<'de> Deserialize<'de> for RawEvent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EventVisitor;
        impl<'de> Visitor<'de> for EventVisitor {
            type Value = RawEvent;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a Chrome trace event object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut pid = 0_i64;
                let mut tid = 0_i64;
                let mut ts_ns = None;
                let mut dur_ns = None;
                let mut ph = None;
                let mut name = String::new();
                let mut cat = String::new();
                let mut id = None;
                let mut id2 = None;
                let mut args = None;

                while let Some(key) = map.next_key::<EventKey>()? {
                    match key {
                        EventKey::Pid => pid = map.next_value::<FlexI64>()?.0.unwrap_or(0),
                        EventKey::Tid => tid = map.next_value::<FlexI64>()?.0.unwrap_or(0),
                        EventKey::Ts => ts_ns = map.next_value::<FlexUsToNs>()?.0,
                        EventKey::Dur => dur_ns = map.next_value::<FlexUsToNs>()?.0,
                        EventKey::Ph => ph = map.next_value::<PhaseByte>()?.0,
                        EventKey::Name => {
                            name = map.next_value::<OptString>()?.0.unwrap_or_default()
                        }
                        EventKey::Cat => cat = map.next_value::<OptString>()?.0.unwrap_or_default(),
                        EventKey::Id => id = map.next_value::<FlexId>()?.0,
                        EventKey::Id2 => id2 = map.next_value::<Id2Value>()?.0,
                        EventKey::Args => args = map.next_value::<Option<RawArgs>>()?,
                        EventKey::Ignored => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(RawEvent {
                    pid,
                    tid,
                    ts_ns,
                    dur_ns,
                    ph,
                    name,
                    cat,
                    id,
                    id2,
                    args,
                })
            }
        }
        deserializer.deserialize_map(EventVisitor)
    }
}

enum EventKey {
    Pid,
    Tid,
    Ts,
    Dur,
    Ph,
    Name,
    Cat,
    Id,
    Id2,
    Args,
    Ignored,
}

impl<'de> Deserialize<'de> for EventKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = EventKey;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a trace event field name")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(match v {
                    "pid" => EventKey::Pid,
                    "tid" => EventKey::Tid,
                    "ts" => EventKey::Ts,
                    "dur" => EventKey::Dur,
                    "ph" => EventKey::Ph,
                    "name" => EventKey::Name,
                    "cat" => EventKey::Cat,
                    "id" => EventKey::Id,
                    "id2" => EventKey::Id2,
                    "args" => EventKey::Args,
                    _ => EventKey::Ignored,
                })
            }
        }
        deserializer.deserialize_str(V)
    }
}

#[derive(Default)]
struct RawArgs {
    name: Option<String>,
    labels: Option<String>,
    sort_index: Option<i64>,
    url: Option<String>,
    line_number: Option<i64>,
    column_number: Option<i64>,
    begin_data: Option<RawBeginData>,
    data: Option<RawEventData>,
}

impl<'de> Deserialize<'de> for RawArgs {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RawArgs;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("event args")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RawArgs::default())
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = RawArgs::default();
                while let Some(key) = map.next_key::<ArgsKey>()? {
                    match key {
                        ArgsKey::Name => out.name = map.next_value::<OptString>()?.0,
                        ArgsKey::Labels => out.labels = map.next_value::<OptString>()?.0,
                        ArgsKey::SortIndex => out.sort_index = map.next_value::<FlexI64>()?.0,
                        ArgsKey::Url => {
                            if let Some(url) = map.next_value::<OptString>()?.0
                                && !url.is_empty()
                            {
                                out.url = Some(url);
                            }
                        }
                        ArgsKey::LineNumber => out.line_number = map.next_value::<FlexI64>()?.0,
                        ArgsKey::ColumnNumber => out.column_number = map.next_value::<FlexI64>()?.0,
                        ArgsKey::BeginData => {
                            out.begin_data = map.next_value::<Option<RawBeginData>>()?
                        }
                        ArgsKey::Data => out.data = map.next_value::<Option<RawEventData>>()?,
                        ArgsKey::Ignored => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(out)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(RawArgs::default())
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(RawArgs::default())
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(RawArgs::default())
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(RawArgs::default())
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(RawArgs::default())
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(RawArgs::default())
            }
        }
        deserializer.deserialize_any(V)
    }
}

enum ArgsKey {
    Name,
    Labels,
    SortIndex,
    Url,
    LineNumber,
    ColumnNumber,
    BeginData,
    Data,
    Ignored,
}

impl<'de> Deserialize<'de> for ArgsKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = ArgsKey;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("args key")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(match v {
                    "name" => ArgsKey::Name,
                    "labels" => ArgsKey::Labels,
                    "sort_index" => ArgsKey::SortIndex,
                    "url" | "fileName" => ArgsKey::Url,
                    "lineNumber" => ArgsKey::LineNumber,
                    "columnNumber" => ArgsKey::ColumnNumber,
                    "beginData" => ArgsKey::BeginData,
                    "data" => ArgsKey::Data,
                    _ => ArgsKey::Ignored,
                })
            }
        }
        deserializer.deserialize_str(V)
    }
}

#[derive(Default)]
struct RawBeginData {
    url: Option<String>,
    start_line: Option<i64>,
}

impl<'de> Deserialize<'de> for RawBeginData {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RawBeginData;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("beginData object")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RawBeginData::default())
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = RawBeginData::default();
                while let Some(key) = map.next_key::<BeginDataKey>()? {
                    match key {
                        BeginDataKey::Url => out.url = map.next_value::<OptString>()?.0,
                        BeginDataKey::StartLine => out.start_line = map.next_value::<FlexI64>()?.0,
                        BeginDataKey::Ignored => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(out)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(RawBeginData::default())
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(RawBeginData::default())
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(RawBeginData::default())
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(RawBeginData::default())
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(RawBeginData::default())
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(RawBeginData::default())
            }
        }
        deserializer.deserialize_any(V)
    }
}

enum BeginDataKey {
    Url,
    StartLine,
    Ignored,
}

impl<'de> Deserialize<'de> for BeginDataKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = BeginDataKey;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("beginData key")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(match v {
                    "url" => BeginDataKey::Url,
                    "startLine" => BeginDataKey::StartLine,
                    _ => BeginDataKey::Ignored,
                })
            }
        }
        deserializer.deserialize_str(V)
    }
}

#[derive(Default)]
struct RawEventData {
    start_time_ns: Option<i128>,
    end_time_ns: Option<i128>,
    time_deltas: Vec<i64>,
    cpu_profile: Option<RawCpuProfile>,
    function_name: Option<String>,
    url: Option<String>,
    line_number: Option<i64>,
    column_number: Option<i64>,
    event_type: Option<String>,
    frames: Vec<RawFrameMeta>,
}

impl<'de> Deserialize<'de> for RawEventData {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RawEventData;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("args.data object")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RawEventData::default())
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = RawEventData::default();
                while let Some(key) = map.next_key::<DataKey>()? {
                    match key {
                        DataKey::StartTime => out.start_time_ns = map.next_value::<FlexUsToNs>()?.0,
                        DataKey::EndTime => out.end_time_ns = map.next_value::<FlexUsToNs>()?.0,
                        DataKey::TimeDeltas => {
                            out.time_deltas = map.next_value::<FlexI64Vec>()?.0;
                        }
                        DataKey::CpuProfile => {
                            out.cpu_profile = map.next_value::<Option<RawCpuProfile>>()?;
                        }
                        DataKey::FunctionName => {
                            out.function_name = map.next_value::<OptString>()?.0;
                        }
                        DataKey::Url => {
                            if let Some(url) = map.next_value::<OptString>()?.0
                                && !url.is_empty()
                            {
                                out.url = Some(url);
                            }
                        }
                        DataKey::LineNumber => out.line_number = map.next_value::<FlexI64>()?.0,
                        DataKey::ColumnNumber => out.column_number = map.next_value::<FlexI64>()?.0,
                        DataKey::EventType => out.event_type = map.next_value::<OptString>()?.0,
                        DataKey::Frames => {
                            out.frames = map.next_value::<FlexFrameMetaVec>()?.0;
                        }
                        DataKey::Ignored => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(out)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(RawEventData::default())
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(RawEventData::default())
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(RawEventData::default())
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(RawEventData::default())
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(RawEventData::default())
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(RawEventData::default())
            }
        }
        deserializer.deserialize_any(V)
    }
}

enum DataKey {
    StartTime,
    EndTime,
    TimeDeltas,
    CpuProfile,
    FunctionName,
    Url,
    LineNumber,
    ColumnNumber,
    EventType,
    Frames,
    Ignored,
}

impl<'de> Deserialize<'de> for DataKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = DataKey;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("args.data key")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(match v {
                    "startTime" => DataKey::StartTime,
                    "endTime" => DataKey::EndTime,
                    "timeDeltas" => DataKey::TimeDeltas,
                    "cpuProfile" => DataKey::CpuProfile,
                    "functionName" => DataKey::FunctionName,
                    "url" | "styleSheetUrl" => DataKey::Url,
                    "lineNumber" => DataKey::LineNumber,
                    "columnNumber" => DataKey::ColumnNumber,
                    "type" => DataKey::EventType,
                    "frames" => DataKey::Frames,
                    _ => DataKey::Ignored,
                })
            }
        }
        deserializer.deserialize_str(V)
    }
}

#[derive(Default)]
struct RawFrameMeta {
    process_id: Option<i64>,
    url: Option<String>,
    is_primary: bool,
}

struct FlexFrameMetaVec(Vec<RawFrameMeta>);

impl<'de> Deserialize<'de> for FlexFrameMetaVec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FlexFrameMetaVec;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("optional frame metadata array")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(item) = seq.next_element::<RawFrameMeta>()? {
                    out.push(item);
                }
                Ok(FlexFrameMetaVec(out))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FlexFrameMetaVec(Vec::new()))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexFrameMetaVec(Vec::new()))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(FlexFrameMetaVec(Vec::new()))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(FlexFrameMetaVec(Vec::new()))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(FlexFrameMetaVec(Vec::new()))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(FlexFrameMetaVec(Vec::new()))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(FlexFrameMetaVec(Vec::new()))
            }
        }
        deserializer.deserialize_any(V)
    }
}

impl<'de> Deserialize<'de> for RawFrameMeta {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RawFrameMeta;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("frame metadata object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = RawFrameMeta::default();
                while let Some(key) = map.next_key::<FrameMetaKey>()? {
                    match key {
                        FrameMetaKey::ProcessId => out.process_id = map.next_value::<FlexI64>()?.0,
                        FrameMetaKey::Url => out.url = map.next_value::<OptString>()?.0,
                        FrameMetaKey::IsPrimary => {
                            if map.next_value::<OptBool>()?.0 == Some(true) {
                                out.is_primary = true;
                            }
                        }
                        FrameMetaKey::Ignored => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(out)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(RawFrameMeta::default())
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RawFrameMeta::default())
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(RawFrameMeta::default())
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(RawFrameMeta::default())
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(RawFrameMeta::default())
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(RawFrameMeta::default())
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(RawFrameMeta::default())
            }
        }
        deserializer.deserialize_any(V)
    }
}

enum FrameMetaKey {
    ProcessId,
    Url,
    IsPrimary,
    Ignored,
}

impl<'de> Deserialize<'de> for FrameMetaKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = FrameMetaKey;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("frame metadata key")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(match v {
                    "processId" => FrameMetaKey::ProcessId,
                    "url" => FrameMetaKey::Url,
                    "isOutermostMainFrame" | "isInPrimaryMainFrame" => FrameMetaKey::IsPrimary,
                    _ => FrameMetaKey::Ignored,
                })
            }
        }
        deserializer.deserialize_str(V)
    }
}

#[derive(Default)]
struct RawCpuProfile {
    nodes: Vec<RawCpuNode>,
    samples: Vec<u64>,
    time_deltas: Vec<i64>,
    start_time_ns: Option<i128>,
    end_time_ns: Option<i128>,
}

impl<'de> Deserialize<'de> for RawCpuProfile {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RawCpuProfile;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("cpuProfile object")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RawCpuProfile::default())
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = RawCpuProfile::default();
                while let Some(key) = map.next_key::<CpuProfileKey>()? {
                    match key {
                        CpuProfileKey::Nodes => {
                            out.nodes = map
                                .next_value::<Option<Vec<RawCpuNode>>>()?
                                .unwrap_or_default();
                        }
                        CpuProfileKey::Samples => {
                            out.samples = map.next_value::<FlexU64Vec>()?.0;
                        }
                        CpuProfileKey::TimeDeltas => {
                            out.time_deltas = map.next_value::<FlexI64Vec>()?.0;
                        }
                        CpuProfileKey::StartTime => {
                            out.start_time_ns = map.next_value::<FlexUsToNs>()?.0;
                        }
                        CpuProfileKey::EndTime => {
                            out.end_time_ns = map.next_value::<FlexUsToNs>()?.0;
                        }
                        CpuProfileKey::Ignored => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(out)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(RawCpuProfile::default())
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(RawCpuProfile::default())
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(RawCpuProfile::default())
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(RawCpuProfile::default())
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(RawCpuProfile::default())
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(RawCpuProfile::default())
            }
        }
        deserializer.deserialize_any(V)
    }
}

enum CpuProfileKey {
    Nodes,
    Samples,
    TimeDeltas,
    StartTime,
    EndTime,
    Ignored,
}

impl<'de> Deserialize<'de> for CpuProfileKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = CpuProfileKey;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("cpuProfile key")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(match v {
                    "nodes" => CpuProfileKey::Nodes,
                    "samples" => CpuProfileKey::Samples,
                    "timeDeltas" => CpuProfileKey::TimeDeltas,
                    "startTime" => CpuProfileKey::StartTime,
                    "endTime" => CpuProfileKey::EndTime,
                    _ => CpuProfileKey::Ignored,
                })
            }
        }
        deserializer.deserialize_str(V)
    }
}

#[derive(Default)]
struct RawCpuNode {
    id: Option<u64>,
    parent: Option<u64>,
    children: Vec<u64>,
    call_frame: Option<RawCallFrame>,
}

impl<'de> Deserialize<'de> for RawCpuNode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RawCpuNode;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("cpuProfile node")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = RawCpuNode::default();
                while let Some(key) = map.next_key::<CpuNodeKey>()? {
                    match key {
                        CpuNodeKey::Id => out.id = map.next_value::<FlexU64>()?.0,
                        CpuNodeKey::Parent => out.parent = map.next_value::<FlexU64>()?.0,
                        CpuNodeKey::Children => out.children = map.next_value::<FlexU64Vec>()?.0,
                        CpuNodeKey::CallFrame => {
                            out.call_frame = map.next_value::<Option<RawCallFrame>>()?;
                        }
                        CpuNodeKey::Ignored => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(out)
            }
        }
        deserializer.deserialize_map(V)
    }
}

enum CpuNodeKey {
    Id,
    Parent,
    Children,
    CallFrame,
    Ignored,
}

impl<'de> Deserialize<'de> for CpuNodeKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = CpuNodeKey;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("cpuProfile node key")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(match v {
                    "id" => CpuNodeKey::Id,
                    "parent" => CpuNodeKey::Parent,
                    "children" => CpuNodeKey::Children,
                    "callFrame" => CpuNodeKey::CallFrame,
                    _ => CpuNodeKey::Ignored,
                })
            }
        }
        deserializer.deserialize_str(V)
    }
}

#[derive(Default)]
struct RawCallFrame {
    function_name: String,
    url: String,
    line_number: Option<i64>,
    column_number: Option<i64>,
}

impl<'de> Deserialize<'de> for RawCallFrame {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RawCallFrame;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("callFrame object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = RawCallFrame::default();
                while let Some(key) = map.next_key::<CallFrameKey>()? {
                    match key {
                        CallFrameKey::FunctionName => {
                            out.function_name =
                                map.next_value::<OptString>()?.0.unwrap_or_default();
                        }
                        CallFrameKey::Url => {
                            out.url = map.next_value::<OptString>()?.0.unwrap_or_default();
                        }
                        CallFrameKey::LineNumber => {
                            out.line_number = map.next_value::<FlexI64>()?.0;
                        }
                        CallFrameKey::ColumnNumber => {
                            out.column_number = map.next_value::<FlexI64>()?.0;
                        }
                        CallFrameKey::Ignored => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(out)
            }
        }
        deserializer.deserialize_map(V)
    }
}

enum CallFrameKey {
    FunctionName,
    Url,
    LineNumber,
    ColumnNumber,
    Ignored,
}

impl<'de> Deserialize<'de> for CallFrameKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = CallFrameKey;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("callFrame key")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(match v {
                    "functionName" => CallFrameKey::FunctionName,
                    "url" => CallFrameKey::Url,
                    "lineNumber" => CallFrameKey::LineNumber,
                    "columnNumber" => CallFrameKey::ColumnNumber,
                    _ => CallFrameKey::Ignored,
                })
            }
        }
        deserializer.deserialize_str(V)
    }
}

// ---------------------------------------------------------------------------
// Flexible primitive deserializers (tolerant of JSON numbers / strings / nulls)
// ---------------------------------------------------------------------------

struct OptString(Option<String>);

impl<'de> Deserialize<'de> for OptString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = OptString;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("optional string")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptString(None))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(OptString(Some(v.to_string())))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(OptString(Some(v)))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(OptString(Some(v.to_string())))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(OptString(Some(v.to_string())))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(OptString(None))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(OptString(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(OptString(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(OptString(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct OptBool(Option<bool>);

impl<'de> Deserialize<'de> for OptBool {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = OptBool;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("optional bool")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(OptBool(Some(v)))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptBool(None))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(OptBool(Some(v != 0)))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(OptBool(Some(v != 0)))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(OptBool(None))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(OptBool(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(OptBool(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(OptBool(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct PhaseByte(Option<u8>);

impl<'de> Deserialize<'de> for PhaseByte {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = PhaseByte;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("event phase string")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(PhaseByte(v.as_bytes().first().copied()))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(PhaseByte(None))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(PhaseByte(None))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(PhaseByte(None))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(PhaseByte(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(PhaseByte(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(PhaseByte(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(PhaseByte(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct FlexId(Option<String>);

impl<'de> Deserialize<'de> for FlexId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FlexId;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("string or integer id")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexId(None))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(FlexId(None))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(FlexId(Some(v.to_string())))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(FlexId(Some(v)))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(FlexId(Some(v.to_string())))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(FlexId(Some(v.to_string())))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                if v.is_finite() {
                    Ok(FlexId(Some(format!("{}", v.round() as i64))))
                } else {
                    Ok(FlexId(None))
                }
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(FlexId(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FlexId(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct Id2Value(Option<String>);

impl<'de> Deserialize<'de> for Id2Value {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Id2Value;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("id2 object")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(Id2Value(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut found = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "local" || key == "global" {
                        let val = map.next_value::<FlexId>()?.0;
                        if found.is_none() {
                            found = val;
                        }
                    } else {
                        let _ = map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(Id2Value(found))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Id2Value(None))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(Id2Value(None))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(Id2Value(None))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(Id2Value(None))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(Id2Value(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(Id2Value(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct FlexI64(Option<i64>);

impl<'de> Deserialize<'de> for FlexI64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FlexI64;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("integer")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexI64(None))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(FlexI64(None))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(FlexI64(Some(v)))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(FlexI64(i64::try_from(v).ok()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                if v.is_finite() && v >= i64::MIN as f64 && v <= i64::MAX as f64 {
                    Ok(FlexI64(Some(v.round() as i64)))
                } else {
                    Ok(FlexI64(None))
                }
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(FlexI64(v.trim().parse::<i64>().ok()))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(FlexI64(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FlexI64(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct FlexU64(Option<u64>);

impl<'de> Deserialize<'de> for FlexU64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FlexU64;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("unsigned integer")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexU64(None))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(FlexU64(None))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(FlexU64(Some(v)))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(FlexU64(u64::try_from(v).ok()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                if v.is_finite() && v >= 0.0 && v <= u64::MAX as f64 {
                    Ok(FlexU64(Some(v.round() as u64)))
                } else {
                    Ok(FlexU64(None))
                }
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(FlexU64(v.trim().parse::<u64>().ok()))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(FlexU64(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FlexU64(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Converts a Chrome trace microsecond number (integer or float) into exact `i128` nanoseconds.
struct FlexUsToNs(Option<i128>);

impl<'de> Deserialize<'de> for FlexUsToNs {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FlexUsToNs;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("microsecond timestamp")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexUsToNs(None))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(FlexUsToNs(None))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(FlexUsToNs(None))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(FlexUsToNs(Some(i128::from(v) * 1_000)))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(FlexUsToNs(Some(i128::from(v) * 1_000)))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                if v.is_finite() {
                    let ns = (v * 1_000.0).round();
                    if ns >= i128::MIN as f64 && ns <= i128::MAX as f64 {
                        return Ok(FlexUsToNs(Some(ns as i128)));
                    }
                }
                Ok(FlexUsToNs(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(FlexUsToNs(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FlexUsToNs(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct FlexI64Vec(Vec<i64>);

impl<'de> Deserialize<'de> for FlexI64Vec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FlexI64Vec;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("array of signed integers")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexI64Vec(Vec::new()))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(FlexI64Vec(Vec::new()))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(FlexI64Vec(Vec::new()))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(FlexI64Vec(Vec::new()))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(FlexI64Vec(Vec::new()))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(FlexI64Vec(Vec::new()))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FlexI64Vec(Vec::new()))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(v) = seq.next_element::<FlexI64>()? {
                    out.push(v.0.unwrap_or(0));
                }
                Ok(FlexI64Vec(out))
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct FlexU64Vec(Vec<u64>);

impl<'de> Deserialize<'de> for FlexU64Vec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FlexU64Vec;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("array of unsigned integers")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FlexU64Vec(Vec::new()))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(FlexU64Vec(Vec::new()))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(FlexU64Vec(Vec::new()))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(FlexU64Vec(Vec::new()))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(FlexU64Vec(Vec::new()))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(FlexU64Vec(Vec::new()))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FlexU64Vec(Vec::new()))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(v) = seq.next_element::<FlexU64>()? {
                    if let Some(n) = v.0 {
                        out.push(n);
                    }
                }
                Ok(FlexU64Vec(out))
            }
        }
        deserializer.deserialize_any(V)
    }
}

// ---------------------------------------------------------------------------
// Collector & Trace Assembly
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Collector {
    seq: usize,
    process_names: HashMap<i64, String>,
    process_labels: HashMap<i64, String>,
    process_sort: HashMap<i64, i64>,
    thread_names: HashMap<(i64, i64), String>,
    thread_sort: HashMap<(i64, i64), i64>,
    primary_renderer_pids: HashSet<i64>,
    saw_chromium_marker: bool,
    saw_devtools_events: bool,
    profiles: HashMap<(i64, String), ProfileAcc>,
    embedded_profiles: Vec<EmbeddedProfile>,
    devtools_complete: Vec<StoredSpan>,
    devtools_be: Vec<StoredBeginEnd>,
    other_complete: Vec<StoredSpan>,
    other_be: Vec<StoredBeginEnd>,
    dropped_overflow: usize,
}

#[derive(Default)]
struct ProfileAcc {
    target_tid: Option<i64>,
    fallback_tid: Option<i64>,
    start_time_ns: Option<i128>,
    end_time_ns: Option<i128>,
    chunks: Vec<ProfileChunkData>,
}

struct ProfileChunkData {
    ts_ns: i128,
    seq: usize,
    nodes: Vec<RawCpuNode>,
    samples: Vec<u64>,
    time_deltas: Vec<i64>,
}

struct EmbeddedProfile {
    pid: i64,
    tid: i64,
    ts_ns: Option<i128>,
    profile: RawCpuProfile,
}

struct StoredSpan {
    pid: i64,
    tid: i64,
    start_ns: i128,
    end_ns: i128,
    seq: usize,
    label: SpanLabel,
}

struct StoredBeginEnd {
    pid: i64,
    tid: i64,
    ts_ns: i128,
    seq: usize,
    is_begin: bool,
    label: SpanLabel,
}

#[derive(Clone)]
struct SpanLabel {
    name: String,
    cat: String,
    file: Option<String>,
    line: Option<u32>,
    column: Option<u32>,
}

impl Collector {
    fn push(&mut self, event: RawEvent) {
        let seq = self.seq;
        self.seq = self.seq.saturating_add(1);
        let Some(ph) = event.ph else {
            return;
        };

        if ph == b'M' {
            self.ingest_metadata(&event);
            return;
        }

        if event.name == "TracingStartedInBrowser" || event.name == "TracingStartedInPage" {
            self.saw_chromium_marker = true;
            if let Some(data) = event.args.as_ref().and_then(|a| a.data.as_ref()) {
                for frame in &data.frames {
                    if let Some(pid) = frame.process_id {
                        if frame.is_primary {
                            self.primary_renderer_pids.insert(pid);
                        }
                        if let Some(url) = frame.url.as_deref().filter(|u| !u.is_empty()) {
                            self.process_labels
                                .entry(pid)
                                .or_insert_with(|| url.to_string());
                        }
                    }
                }
            }
            return;
        }

        if event.name == "Profile" && matches!(ph, b'P' | b'I' | b'i') {
            self.saw_chromium_marker = true;
            let Some(profile_id) = event.id.or(event.id2) else {
                return;
            };
            let start_ns = event
                .args
                .as_ref()
                .and_then(|a| a.data.as_ref())
                .and_then(|d| d.start_time_ns)
                .or(event.ts_ns);
            let acc = self.profiles.entry((event.pid, profile_id)).or_default();
            acc.target_tid = Some(event.tid);
            if let Some(start) = start_ns {
                acc.start_time_ns = Some(start);
            }
            self.discard_other_if_chromium();
            return;
        }

        if event.name == "ProfileChunk" && matches!(ph, b'P' | b'I' | b'i') {
            self.saw_chromium_marker = true;
            let Some(profile_id) = event.id.or(event.id2) else {
                return;
            };
            let acc = self.profiles.entry((event.pid, profile_id)).or_default();
            if acc.fallback_tid.is_none() {
                acc.fallback_tid = Some(event.tid);
            }
            if let Some(mut data) = event.args.and_then(|a| a.data) {
                if let Some(end) = data.end_time_ns {
                    acc.end_time_ns = Some(acc.end_time_ns.map_or(end, |prev| prev.max(end)));
                }
                if let Some(mut cp) = data.cpu_profile {
                    if let Some(end) = cp.end_time_ns {
                        acc.end_time_ns = Some(acc.end_time_ns.map_or(end, |prev| prev.max(end)));
                    }
                    if data.time_deltas.is_empty() && !cp.time_deltas.is_empty() {
                        data.time_deltas = std::mem::take(&mut cp.time_deltas);
                    }
                    if !cp.nodes.is_empty() || !cp.samples.is_empty() {
                        acc.chunks.push(ProfileChunkData {
                            ts_ns: event.ts_ns.unwrap_or(0),
                            seq,
                            nodes: cp.nodes,
                            samples: cp.samples,
                            time_deltas: data.time_deltas,
                        });
                    }
                }
            }
            self.discard_other_if_chromium();
            return;
        }

        if event.name == "CpuProfile" && matches!(ph, b'I' | b'i' | b'P') {
            self.saw_chromium_marker = true;
            if let Some(cp) = event.args.and_then(|a| a.data).and_then(|d| d.cpu_profile)
                && (!cp.nodes.is_empty() || !cp.samples.is_empty())
            {
                self.embedded_profiles.push(EmbeddedProfile {
                    pid: event.pid,
                    tid: event.tid,
                    ts_ns: event.ts_ns,
                    profile: cp,
                });
                self.discard_other_if_chromium();
            }
            return;
        }

        match ph {
            b'X' => {
                let (Some(start_ns), Some(dur_ns)) = (event.ts_ns, event.dur_ns) else {
                    return;
                };
                if dur_ns <= 0 || event.name.is_empty() {
                    return;
                }
                let is_dt = is_devtools_event(&event.cat, &event.name);
                if is_dt {
                    self.saw_devtools_events = true;
                    self.discard_other_if_chromium();
                    if self.devtools_complete.len() >= MAX_BUFFERED_EVENTS {
                        self.dropped_overflow = self.dropped_overflow.saturating_add(1);
                        return;
                    }
                    let label = build_span_label(&event);
                    self.devtools_complete.push(StoredSpan {
                        pid: event.pid,
                        tid: event.tid,
                        start_ns,
                        end_ns: start_ns.saturating_add(dur_ns),
                        seq,
                        label,
                    });
                } else if !self.has_chromium_timeline() && !is_chromium_noise(&event.name) {
                    if self.other_complete.len() >= MAX_BUFFERED_EVENTS {
                        self.dropped_overflow = self.dropped_overflow.saturating_add(1);
                        return;
                    }
                    let label = build_span_label(&event);
                    self.other_complete.push(StoredSpan {
                        pid: event.pid,
                        tid: event.tid,
                        start_ns,
                        end_ns: start_ns.saturating_add(dur_ns),
                        seq,
                        label,
                    });
                }
            }
            b'B' | b'E' => {
                let Some(ts_ns) = event.ts_ns else {
                    return;
                };
                let is_begin = ph == b'B';
                if is_begin && event.name.is_empty() {
                    return;
                }
                let is_dt = is_devtools_event(&event.cat, &event.name)
                    || (!is_begin && event.cat.is_empty() && event.name.is_empty());
                if is_dt && (self.saw_devtools_events || is_devtools_event(&event.cat, &event.name))
                {
                    if is_devtools_event(&event.cat, &event.name) {
                        self.saw_devtools_events = true;
                        self.discard_other_if_chromium();
                    }
                    if self.devtools_be.len() >= MAX_BUFFERED_EVENTS {
                        self.dropped_overflow = self.dropped_overflow.saturating_add(1);
                        return;
                    }
                    let label = build_span_label(&event);
                    self.devtools_be.push(StoredBeginEnd {
                        pid: event.pid,
                        tid: event.tid,
                        ts_ns,
                        seq,
                        is_begin,
                        label,
                    });
                } else if !self.has_chromium_timeline() && !is_chromium_noise(&event.name) {
                    if self.other_be.len() >= MAX_BUFFERED_EVENTS {
                        self.dropped_overflow = self.dropped_overflow.saturating_add(1);
                        return;
                    }
                    let label = build_span_label(&event);
                    self.other_be.push(StoredBeginEnd {
                        pid: event.pid,
                        tid: event.tid,
                        ts_ns,
                        seq,
                        is_begin,
                        label,
                    });
                }
            }
            _ => {}
        }
    }

    fn has_chromium_timeline(&self) -> bool {
        self.saw_devtools_events || !self.profiles.is_empty() || !self.embedded_profiles.is_empty()
    }

    fn discard_other_if_chromium(&mut self) {
        if !self.other_complete.is_empty() {
            self.other_complete.clear();
            self.other_complete.shrink_to_fit();
        }
        if !self.other_be.is_empty() {
            self.other_be.clear();
            self.other_be.shrink_to_fit();
        }
    }

    fn ingest_metadata(&mut self, event: &RawEvent) {
        let Some(args) = event.args.as_ref() else {
            return;
        };
        match event.name.as_str() {
            "process_name" => {
                if let Some(name) = args.name.as_deref().filter(|n| !n.is_empty()) {
                    if matches!(name, "Browser" | "Renderer" | "GPU Process" | "Utility") {
                        self.saw_chromium_marker = true;
                    }
                    self.process_names.insert(event.pid, name.to_string());
                }
            }
            "process_labels" => {
                if let Some(labels) = args.labels.as_deref().filter(|n| !n.is_empty()) {
                    self.process_labels.insert(event.pid, labels.to_string());
                }
            }
            "process_sort_index" => {
                if let Some(idx) = args.sort_index {
                    self.process_sort.insert(event.pid, idx);
                }
            }
            "thread_name" => {
                if let Some(name) = args.name.as_deref().filter(|n| !n.is_empty()) {
                    if name == "CrRendererMain" || name == "CrBrowserMain" || name == "CrGpuMain" {
                        self.saw_chromium_marker = true;
                    }
                    self.thread_names
                        .insert((event.pid, event.tid), name.to_string());
                }
            }
            "thread_sort_index" => {
                if let Some(idx) = args.sort_index {
                    self.thread_sort.insert((event.pid, event.tid), idx);
                }
            }
            _ => {}
        }
    }

    fn finish(mut self) -> Result<Trace, Error> {
        let mut trace = Trace::new("chrome-trace", WeightKind::SampledTime, "microseconds");

        // 1. Reconstruct all V8 CPU profiles into per-thread timed sample lists.
        let mut v8_by_thread: HashMap<(i64, i64), Vec<TimedJsSample>> = HashMap::new();
        let mut adjusted_deltas = 0_u64;
        let mut v8_profile_bounds: Vec<(i128, i128)> = Vec::new();

        let profiles = std::mem::take(&mut self.profiles);
        for ((pid, _profile_id), acc) in profiles {
            if let Some(reconstructed) =
                reconstruct_chunked_profile(pid, acc, &mut trace, &mut adjusted_deltas)
            {
                if let Some(bounds) = reconstructed.bounds_ns {
                    v8_profile_bounds.push(bounds);
                }
                v8_by_thread
                    .entry((pid, reconstructed.tid))
                    .or_default()
                    .extend(reconstructed.samples);
            }
        }
        let embedded = std::mem::take(&mut self.embedded_profiles);
        for emb in embedded {
            if let Some(reconstructed) =
                reconstruct_embedded_profile(emb, &mut trace, &mut adjusted_deltas)
            {
                if let Some(bounds) = reconstructed.bounds_ns {
                    v8_profile_bounds.push(bounds);
                }
                v8_by_thread
                    .entry((reconstructed.pid, reconstructed.tid))
                    .or_default()
                    .extend(reconstructed.samples);
            }
        }

        let has_v8_profiles = v8_by_thread.values().any(|v| !v.is_empty());

        // 2. Pair B/E events and collect X spans per (pid, tid).
        let use_devtools = self.saw_devtools_events || has_v8_profiles;
        let (complete_src, be_src) = if use_devtools {
            (
                std::mem::take(&mut self.devtools_complete),
                std::mem::take(&mut self.devtools_be),
            )
        } else {
            (
                std::mem::take(&mut self.other_complete),
                std::mem::take(&mut self.other_be),
            )
        };
        let is_chromium = self.saw_chromium_marker || use_devtools;

        let mut spans_by_thread: HashMap<(i64, i64), Vec<RawSpanNs>> = HashMap::new();
        for sp in complete_src {
            spans_by_thread
                .entry((sp.pid, sp.tid))
                .or_default()
                .push(RawSpanNs {
                    start_ns: sp.start_ns,
                    end_ns: sp.end_ns,
                    seq: sp.seq,
                    label: sp.label,
                });
        }
        pair_begin_end(be_src, &mut spans_by_thread);

        // 3. Select threads to include.
        let selected = self.select_threads(
            &v8_by_thread,
            &spans_by_thread,
            has_v8_profiles,
            is_chromium,
        );
        if selected.is_empty() {
            trace.timeline = None;
            trace.timeline_disabled =
                Some("This Chrome trace contains no timed events or CPU samples.".to_string());
            return Ok(trace);
        }

        // 4. Determine whether any non-idle work exists across selected threads.
        let has_non_idle_work = selected.iter().any(|key| {
            spans_by_thread.get(key).is_some_and(|s| !s.is_empty())
                || v8_by_thread
                    .get(key)
                    .is_some_and(|samples| samples.iter().any(|s| !s.is_idle))
        });

        // 5. Compute shared timeline origin [min_ns, max_ns] strictly from selected threads.
        let mut min_ns = i128::MAX;
        let mut max_ns = i128::MIN;
        for key in &selected {
            if let Some(spans) = spans_by_thread.get(key) {
                for sp in spans {
                    min_ns = min_ns.min(sp.start_ns);
                    max_ns = max_ns.max(sp.end_ns);
                }
            }
            if let Some(samples) = v8_by_thread.get(key) {
                for sample in samples {
                    if has_non_idle_work && sample.is_idle {
                        // Still include idle samples in timeline span so idle gaps stay honest!
                        min_ns = min_ns.min(sample.start_ns);
                        max_ns = max_ns.max(sample.end_ns);
                        continue;
                    }
                    min_ns = min_ns.min(sample.start_ns);
                    max_ns = max_ns.max(sample.end_ns);
                }
            }
        }
        for (start, end) in v8_profile_bounds {
            if start < max_ns && end > min_ns {
                min_ns = min_ns.min(start);
                max_ns = max_ns.max(end);
            }
        }
        if min_ns == i128::MAX || max_ns <= min_ns {
            trace.timeline = None;
            trace.timeline_disabled =
                Some("This Chrome trace contains no timed events or CPU samples.".to_string());
            return Ok(trace);
        }

        // 6. Assign clean, unique display names and emit merged disjoint samples per thread.
        let thread_labels = self.build_thread_labels(&selected, is_chromium);
        let mut timeline_end_ns = u64::try_from(max_ns - min_ns).unwrap_or(u64::MAX);

        for (key, display_name) in selected.into_iter().zip(thread_labels) {
            let thread_id = trace.add_thread(display_name, TrackKind::Thread);

            let raw_spans = spans_by_thread.remove(&key).unwrap_or_default();
            let mut trace_intervals: Vec<MergeInterval> = Vec::with_capacity(raw_spans.len());
            for sp in raw_spans {
                let start = to_rel_ns(sp.start_ns, min_ns);
                let end = to_rel_ns(sp.end_ns, min_ns);
                if end <= start {
                    continue;
                }
                let frame = intern_span_frame(&mut trace, &sp.label, is_chromium);
                trace_intervals.push(MergeInterval {
                    start,
                    end,
                    frame,
                    is_js: false,
                    seq: sp.seq,
                });
            }
            sanitize_nested_intervals(&mut trace_intervals);

            let mut js_samples = v8_by_thread.remove(&key).unwrap_or_default();
            js_samples.sort_by_key(|s| s.start_ns);

            let mut merged_intervals = trace_intervals.clone();
            let js_intervals =
                build_js_intervals(&js_samples, &trace_intervals, min_ns, has_non_idle_work);
            merged_intervals.extend(js_intervals);

            let thread_max_end = emit_sweepline_samples(&mut trace, thread_id, merged_intervals)?;
            timeline_end_ns = timeline_end_ns.max(thread_max_end);
        }

        trace.timeline = Some((0, timeline_end_ns));
        if timeline_end_ns > 0 {
            trace.wall_ns = Some(timeline_end_ns);
        }
        if adjusted_deltas > 0 {
            trace.notes.push(format!(
                "{adjusted_deltas} out-of-order or zero V8 timeDeltas were sorted chronologically"
            ));
        }
        if self.dropped_overflow > 0 {
            trace.notes.push(format!(
                "{} trace events were skipped after reaching the {MAX_BUFFERED_EVENTS} event buffer limit",
                self.dropped_overflow
            ));
        }
        Ok(trace)
    }

    fn select_threads(
        &self,
        v8_by_thread: &HashMap<(i64, i64), Vec<TimedJsSample>>,
        spans_by_thread: &HashMap<(i64, i64), Vec<RawSpanNs>>,
        has_v8_profiles: bool,
        is_chromium: bool,
    ) -> Vec<(i64, i64)> {
        let mut all_keys: HashSet<(i64, i64)> = HashSet::new();
        for (k, samples) in v8_by_thread {
            if !samples.is_empty() {
                all_keys.insert(*k);
            }
        }
        for (k, spans) in spans_by_thread {
            if !spans.is_empty() {
                all_keys.insert(*k);
            }
        }
        if all_keys.is_empty() {
            return Vec::new();
        }

        let mut picked: Vec<(i64, i64)> = if has_v8_profiles {
            all_keys
                .iter()
                .copied()
                .filter(|key| {
                    if v8_by_thread.get(key).is_some_and(|v| !v.is_empty()) {
                        return true;
                    }
                    if self.is_internal_tracer_thread(*key) {
                        return false;
                    }
                    let proc_name = self.process_names.get(&key.0).map(String::as_str);
                    if proc_name == Some("Browser") || proc_name == Some("Utility") {
                        return false;
                    }
                    // Include non-JS Renderer/GPU threads only when they carry meaningful
                    // rendering/raster/GPU work rather than bare RunTask boilerplate.
                    spans_by_thread.get(key).is_some_and(|spans| {
                        spans.iter().any(|s| is_meaningful_aux_event(&s.label.name))
                    })
                })
                .collect()
        } else if is_chromium {
            let preferred: Vec<(i64, i64)> = all_keys
                .iter()
                .copied()
                .filter(|key| {
                    if self.is_internal_tracer_thread(*key) {
                        return false;
                    }
                    let proc_name = self.process_names.get(&key.0).map(String::as_str);
                    if proc_name == Some("Browser") {
                        return false;
                    }
                    spans_by_thread.get(key).is_some_and(|spans| {
                        spans.iter().any(|s| is_meaningful_aux_event(&s.label.name))
                    })
                })
                .collect();
            if !preferred.is_empty() {
                preferred
            } else {
                all_keys
                    .iter()
                    .copied()
                    .filter(|key| !self.is_internal_tracer_thread(*key))
                    .collect()
            }
        } else {
            all_keys.iter().copied().collect()
        };

        if picked.is_empty() {
            picked = all_keys.into_iter().collect();
        }

        let weight_of = |key: &(i64, i64)| -> i128 {
            let v8_w: i128 = v8_by_thread
                .get(key)
                .map(|s| {
                    s.iter()
                        .filter(|sample| !sample.is_idle)
                        .map(|sample| sample.end_ns - sample.start_ns)
                        .sum()
                })
                .unwrap_or(0);
            let span_w: i128 = spans_by_thread
                .get(key)
                .map(|s| s.iter().map(|sp| sp.end_ns - sp.start_ns).sum())
                .unwrap_or(0);
            v8_w.max(span_w)
        };

        picked.sort_by(|a, b| {
            let pa = self.thread_priority(*a, v8_by_thread, is_chromium);
            let pb = self.thread_priority(*b, v8_by_thread, is_chromium);
            pa.cmp(&pb)
                .then_with(|| {
                    if is_chromium {
                        weight_of(b).cmp(&weight_of(a))
                    } else {
                        let psa = self.process_sort.get(&a.0).copied().unwrap_or(0);
                        let psb = self.process_sort.get(&b.0).copied().unwrap_or(0);
                        let tsa = self.thread_sort.get(a).copied().unwrap_or(0);
                        let tsb = self.thread_sort.get(b).copied().unwrap_or(0);
                        psa.cmp(&psb)
                            .then_with(|| a.0.cmp(&b.0))
                            .then_with(|| tsa.cmp(&tsb))
                            .then_with(|| a.1.cmp(&b.1))
                    }
                })
                .then_with(|| a.cmp(b))
        });
        picked
    }

    fn is_internal_tracer_thread(&self, key: (i64, i64)) -> bool {
        let Some(name) = self.thread_names.get(&key).map(String::as_str) else {
            return false;
        };
        matches!(
            name,
            "PerfettoTrace"
                | "MemoryInfra"
                | "v8:ProfEvntProc"
                | "Chrome_DevToolsHandlerThread"
                | "Chrome_IOThread"
                | "Chrome_ChildIOThread"
                | "ThreadPoolServiceThread"
                | "swapper"
        )
    }

    fn thread_priority(
        &self,
        key: (i64, i64),
        v8_by_thread: &HashMap<(i64, i64), Vec<TimedJsSample>>,
        is_chromium: bool,
    ) -> u8 {
        if !is_chromium {
            return 5;
        }
        let tname = self
            .thread_names
            .get(&key)
            .map(String::as_str)
            .unwrap_or("");
        let has_v8 = v8_by_thread.get(&key).is_some_and(|v| !v.is_empty());
        if tname == "CrRendererMain" && self.primary_renderer_pids.contains(&key.0) {
            return 0;
        }
        if tname == "CrRendererMain" {
            return 1;
        }
        if has_v8 && (tname.contains("Worker") || tname.contains("Worklet")) {
            return 2;
        }
        if has_v8 {
            return 3;
        }
        if tname == "Compositor" {
            return 4;
        }
        if tname.starts_with("CompositorTileWorker") || tname.contains("Raster") {
            return 5;
        }
        if tname == "CrGpuMain" || tname == "VizCompositorThread" {
            return 6;
        }
        7
    }

    fn build_thread_labels(&self, selected: &[(i64, i64)], is_chromium: bool) -> Vec<String> {
        let mut base_names: Vec<String> = Vec::with_capacity(selected.len());
        let mut counts: HashMap<String, usize> = HashMap::new();

        for &(pid, tid) in selected {
            let tname = self.thread_names.get(&(pid, tid)).map(String::as_str);
            let pname = self.process_names.get(&pid).map(String::as_str);
            let base = if is_chromium {
                match tname {
                    Some("CrRendererMain") => "Main".to_string(),
                    Some("DedicatedWorker thread") => "Worker".to_string(),
                    Some("ServiceWorker thread") => "ServiceWorker".to_string(),
                    Some("SharedWorker thread") => "SharedWorker".to_string(),
                    Some("CrGpuMain") => "GPU".to_string(),
                    Some("CrBrowserMain") => "Browser".to_string(),
                    Some(n) if n.starts_with("CompositorTileWorker") => "Raster".to_string(),
                    Some(n) => n.to_string(),
                    None => match pname {
                        Some(p) => format!("{p} ({tid})"),
                        None => format!("Thread {tid}"),
                    },
                }
            } else {
                match (pname, tname) {
                    (_, Some(t)) => t.to_string(),
                    (Some(p), None) => format!("{p} ({tid})"),
                    (None, None) => format!("Thread {tid}"),
                }
            };
            *counts.entry(base.clone()).or_insert(0) += 1;
            base_names.push(base);
        }

        let mut used: HashSet<String> = HashSet::new();
        let mut out = Vec::with_capacity(selected.len());
        for (&(pid, tid), base) in selected.iter().zip(base_names) {
            let mut label = if counts.get(&base).copied().unwrap_or(0) > 1 {
                if base == "Main" {
                    if let Some(host) = self.short_process_label(pid) {
                        format!("Main · {host}")
                    } else {
                        format!("Main ({pid})")
                    }
                } else if let Some(pname) = self.process_names.get(&pid)
                    && !is_chromium
                {
                    format!("{pname} · {base} ({tid})")
                } else {
                    format!("{base} ({tid})")
                }
            } else {
                base
            };
            if !used.insert(label.clone()) {
                label = format!("{label} ({pid}:{tid})");
                used.insert(label.clone());
            }
            out.push(label);
        }
        out
    }

    fn short_process_label(&self, pid: i64) -> Option<String> {
        let raw = self.process_labels.get(&pid)?.trim();
        if raw.is_empty() || raw == "about:blank" {
            return None;
        }
        let stripped = raw
            .strip_prefix("https://")
            .or_else(|| raw.strip_prefix("http://"))
            .unwrap_or(raw);
        let host = stripped.split('/').next().unwrap_or(stripped).trim();
        if host.is_empty() {
            return None;
        }
        let max_chars = 18;
        let truncated: String = host.chars().take(max_chars).collect();
        Some(truncated)
    }
}

// ---------------------------------------------------------------------------
// V8 Profile / ProfileChunk / CpuProfile reconstruction
// ---------------------------------------------------------------------------

struct ReconstructedProfile {
    pid: i64,
    tid: i64,
    samples: Vec<TimedJsSample>,
    bounds_ns: Option<(i128, i128)>,
}

struct TimedJsSample {
    start_ns: i128,
    end_ns: i128,
    frames: Vec<u32>,
    is_idle: bool,
    is_program: bool,
}

struct V8Node {
    runtime: Runtime,
    name: String,
    file: Option<String>,
    line: Option<u32>,
    column: Option<u32>,
    parent: Option<u64>,
    is_root: bool,
}

fn reconstruct_chunked_profile(
    pid: i64,
    mut acc: ProfileAcc,
    trace: &mut Trace,
    adjusted_deltas: &mut u64,
) -> Option<ReconstructedProfile> {
    if acc.chunks.is_empty() {
        return None;
    }
    acc.chunks.sort_by_key(|c| (c.ts_ns, c.seq));
    let tid = acc.target_tid.or(acc.fallback_tid).unwrap_or(0);
    let start_ns = acc.start_time_ns.unwrap_or_else(|| acc.chunks[0].ts_ns);

    let mut raw_nodes: Vec<RawCpuNode> = Vec::new();
    let mut samples: Vec<u64> = Vec::new();
    let mut time_deltas: Vec<i64> = Vec::new();

    for chunk in acc.chunks {
        raw_nodes.extend(chunk.nodes);
        let sample_count = chunk.samples.len();
        samples.extend(chunk.samples);
        if chunk.time_deltas.len() == sample_count {
            time_deltas.extend(chunk.time_deltas);
        } else {
            for i in 0..sample_count {
                time_deltas.push(chunk.time_deltas.get(i).copied().unwrap_or(100));
            }
        }
    }
    if samples.is_empty() || raw_nodes.is_empty() {
        return None;
    }

    build_v8_timed_samples(
        pid,
        tid,
        start_ns,
        acc.end_time_ns,
        &raw_nodes,
        &samples,
        &time_deltas,
        trace,
        adjusted_deltas,
    )
}

fn reconstruct_embedded_profile(
    emb: EmbeddedProfile,
    trace: &mut Trace,
    adjusted_deltas: &mut u64,
) -> Option<ReconstructedProfile> {
    let cp = emb.profile;
    if cp.samples.is_empty() || cp.nodes.is_empty() {
        return None;
    }
    let start_ns = cp.start_time_ns.or(emb.ts_ns).unwrap_or(0);
    let mut deltas = cp.time_deltas;
    if deltas.len() < cp.samples.len() {
        deltas.resize(cp.samples.len(), 100);
    }
    build_v8_timed_samples(
        emb.pid,
        emb.tid,
        start_ns,
        cp.end_time_ns,
        &cp.nodes,
        &cp.samples,
        &deltas[..cp.samples.len()],
        trace,
        adjusted_deltas,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_v8_timed_samples(
    pid: i64,
    tid: i64,
    start_ns: i128,
    end_ns: Option<i128>,
    raw_nodes: &[RawCpuNode],
    samples: &[u64],
    time_deltas_us: &[i64],
    trace: &mut Trace,
    adjusted_deltas: &mut u64,
) -> Option<ReconstructedProfile> {
    let default_runtime = detect_v8_runtime(raw_nodes);
    let mut nodes: HashMap<u64, V8Node> = HashMap::with_capacity(raw_nodes.len());
    let mut child_links: Vec<(u64, Vec<u64>)> = Vec::new();

    for raw in raw_nodes {
        let Some(id) = raw.id else {
            continue;
        };
        let (runtime, name, file, line, column) = match &raw.call_frame {
            Some(cf) => {
                let (rt, nm) = match split_runtime_prefix(&cf.function_name) {
                    Some((rt, nm)) => (rt, nm),
                    None => (default_runtime, cf.function_name.as_str()),
                };
                let name = if nm.is_empty() {
                    "(anonymous)".to_string()
                } else {
                    nm.to_string()
                };
                let file = if cf.url.is_empty() {
                    None
                } else {
                    Some(cf.url.clone())
                };
                (
                    rt,
                    name,
                    file,
                    zero_based_pos(cf.line_number),
                    zero_based_pos(cf.column_number),
                )
            }
            None => (default_runtime, "(anonymous)".to_string(), None, None, None),
        };
        if !raw.children.is_empty() {
            child_links.push((id, raw.children.clone()));
        }
        let is_root = name == "(root)";
        nodes.insert(
            id,
            V8Node {
                runtime,
                name,
                file,
                line,
                column,
                parent: raw.parent,
                is_root,
            },
        );
    }
    for (parent_id, children) in child_links {
        for child_id in children {
            if let Some(child) = nodes.get_mut(&child_id)
                && child.parent.is_none()
            {
                child.parent = Some(parent_id);
            }
        }
    }

    let (intervals, timeline_end_ns, adjusted) =
        v8_samples_to_intervals(start_ns, end_ns, samples, time_deltas_us);
    *adjusted_deltas = adjusted_deltas.saturating_add(adjusted);

    let mut interned_frames: HashMap<u64, u32> = HashMap::new();
    let mut resolved_stacks: HashMap<u64, (Vec<u32>, bool, bool)> = HashMap::new();
    let mut out = Vec::with_capacity(intervals.len());

    for (s_ns, e_ns, node_id) in intervals {
        let (frames, is_idle, is_program) = if let Some(cached) = resolved_stacks.get(&node_id) {
            cached.clone()
        } else {
            let Some(stack) = walk_v8_stack(&nodes, &mut interned_frames, trace, node_id) else {
                continue;
            };
            let leaf_name = stack
                .last()
                .map(|&fid| trace.frames[fid as usize].name.as_str());
            let is_idle = leaf_name == Some("(idle)");
            let is_program = leaf_name == Some("(program)");
            resolved_stacks.insert(node_id, (stack.clone(), is_idle, is_program));
            (stack, is_idle, is_program)
        };
        if frames.is_empty() || e_ns <= s_ns {
            continue;
        }
        out.push(TimedJsSample {
            start_ns: s_ns,
            end_ns: e_ns,
            frames,
            is_idle,
            is_program,
        });
    }

    if out.is_empty() {
        return None;
    }
    let min_bound_ns = out.first().map_or(start_ns, |s| start_ns.min(s.start_ns));
    let bounds_ns = Some((min_bound_ns, timeline_end_ns));
    Some(ReconstructedProfile {
        pid,
        tid,
        samples: out,
        bounds_ns,
    })
}

/// Convert V8 `samples` and signed `timeDeltas` into chronologically sorted
/// `[start_ns, end_ns)` intervals.
///
/// Matches Chrome DevTools' `CPUProfileDataModel`: accumulate signed deltas
/// directly from `start_ns` so out-of-order (negative) `timeDeltas` do not
/// introduce cumulative clock drift relative to Blink trace events, then
/// stably sort samples by timestamp before deriving each interval's duration.
fn v8_samples_to_intervals(
    start_ns: i128,
    end_ns: Option<i128>,
    samples: &[u64],
    raw_deltas_us: &[i64],
) -> (Vec<(i128, i128, u64)>, i128, u64) {
    let n = samples.len().min(raw_deltas_us.len());
    if n == 0 {
        return (Vec::new(), start_ns, 0);
    }
    let mut adjusted = 0_u64;
    let mut timed: Vec<(i128, usize, u64)> = Vec::with_capacity(n);
    let mut cursor_ns = start_ns;
    let mut out_of_order = false;
    let mut max_seen_ns = start_ns;

    for i in 0..n {
        let delta_us = raw_deltas_us[i];
        if delta_us < 0 {
            adjusted = adjusted.saturating_add(1);
            out_of_order = true;
        } else if delta_us == 0 && i > 0 {
            adjusted = adjusted.saturating_add(1);
        }
        cursor_ns = cursor_ns.saturating_add(i128::from(delta_us) * 1_000);
        if cursor_ns < max_seen_ns {
            out_of_order = true;
        } else {
            max_seen_ns = cursor_ns;
        }
        timed.push((cursor_ns, i, samples[i]));
    }

    if out_of_order {
        timed.sort_by_key(|&(ts, idx, _)| (ts, idx));
    }

    let mut out = Vec::with_capacity(n);
    let mut positive_sum_ns: i128 = 0;
    let mut positive_count: i128 = 0;
    for i in 0..(n - 1) {
        let s = timed[i].0;
        let e = timed[i + 1].0;
        if e > s {
            positive_sum_ns = positive_sum_ns.saturating_add(e - s);
            positive_count += 1;
            out.push((s, e, timed[i].2));
        }
    }

    let last_s = timed[n - 1].0;
    let mean_step_ns = if positive_count > 0 {
        (positive_sum_ns / positive_count).max(1_000)
    } else {
        1_000
    };
    let last_e = match end_ns {
        Some(end) if end > last_s => end,
        _ => last_s.saturating_add(mean_step_ns),
    };
    out.push((last_s, last_e, timed[n - 1].2));
    let timeline_end_ns = end_ns.map_or(last_e, |e| e.max(last_e));
    (out, timeline_end_ns, adjusted)
}

fn detect_v8_runtime(nodes: &[RawCpuNode]) -> Runtime {
    for node in nodes {
        if let Some(cf) = &node.call_frame
            && cf.url.starts_with("node:")
        {
            return Runtime::Node;
        }
    }
    Runtime::Browser
}

fn walk_v8_stack(
    nodes: &HashMap<u64, V8Node>,
    interned: &mut HashMap<u64, u32>,
    trace: &mut Trace,
    mut id: u64,
) -> Option<Vec<u32>> {
    let mut leaf_to_root = Vec::new();
    let mut seen = HashSet::new();
    for _ in 0..MAX_DEPTH {
        if !seen.insert(id) {
            break;
        }
        let node = nodes.get(&id)?;
        if !node.is_root {
            let fid = if let Some(&fid) = interned.get(&id) {
                fid
            } else {
                let module = if node.name == "(garbage collector)" {
                    Some("GC".to_string())
                } else if node.name == "(program)" || node.name == "(idle)" {
                    Some("System".to_string())
                } else {
                    None
                };
                let fid = trace.intern_normalized(ViewFrame {
                    name: node.name.clone(),
                    file: node.file.clone(),
                    line: node.line,
                    column: node.column,
                    runtime: node.runtime,
                    module,
                    address: None,
                    system: false,
                });
                interned.insert(id, fid);
                fid
            };
            leaf_to_root.push(fid);
        }
        match node.parent {
            Some(parent) => id = parent,
            None => {
                leaf_to_root.reverse();
                return Some(leaf_to_root);
            }
        }
    }
    leaf_to_root.reverse();
    Some(leaf_to_root)
}

// ---------------------------------------------------------------------------
// B/E pairing, event classification, and DevTools-style timeline merging
// ---------------------------------------------------------------------------

struct RawSpanNs {
    start_ns: i128,
    end_ns: i128,
    seq: usize,
    label: SpanLabel,
}

fn pair_begin_end(mut events: Vec<StoredBeginEnd>, out: &mut HashMap<(i64, i64), Vec<RawSpanNs>>) {
    if events.is_empty() {
        return;
    }
    events.sort_by_key(|e| (e.pid, e.tid, e.ts_ns, e.seq));
    let mut cur_key: Option<(i64, i64)> = None;
    let mut stack: Vec<StoredBeginEnd> = Vec::new();

    for ev in events {
        let key = (ev.pid, ev.tid);
        if cur_key != Some(key) {
            stack.clear();
            cur_key = Some(key);
        }
        if ev.is_begin {
            if stack.len() < MAX_DEPTH {
                stack.push(ev);
            }
        } else if let Some(open) = pop_matching_begin(&mut stack, &ev.label.name)
            && ev.ts_ns > open.ts_ns
        {
            out.entry(key).or_default().push(RawSpanNs {
                start_ns: open.ts_ns,
                end_ns: ev.ts_ns,
                seq: open.seq,
                label: open.label,
            });
        }
    }
}

fn pop_matching_begin(stack: &mut Vec<StoredBeginEnd>, end_name: &str) -> Option<StoredBeginEnd> {
    if stack.is_empty() {
        return None;
    }
    if end_name.is_empty() || stack.last().is_some_and(|b| b.label.name == end_name) {
        return stack.pop();
    }
    if let Some(pos) = stack.iter().rposition(|b| b.label.name == end_name) {
        let matched = stack.remove(pos);
        stack.truncate(pos);
        return Some(matched);
    }
    None
}

#[derive(Clone)]
struct MergeInterval {
    start: u64,
    end: u64,
    frame: u32,
    is_js: bool,
    seq: usize,
}

fn sanitize_nested_intervals(spans: &mut Vec<MergeInterval>) {
    spans.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| b.end.cmp(&a.end))
            .then_with(|| a.seq.cmp(&b.seq))
    });
    let mut open_ends: Vec<u64> = Vec::new();
    let mut write = 0;
    for read in 0..spans.len() {
        let mut span = spans[read].clone();
        while open_ends.last().is_some_and(|&e| e <= span.start) {
            open_ends.pop();
        }
        if let Some(&parent_end) = open_ends.last()
            && span.end > parent_end
        {
            span.end = parent_end;
        }
        if span.end > span.start {
            open_ends.push(span.end);
            spans[write] = span;
            write += 1;
        }
    }
    spans.truncate(write);
}

fn build_js_intervals(
    samples: &[TimedJsSample],
    trace_spans: &[MergeInterval],
    min_ns: i128,
    has_non_idle_work: bool,
) -> Vec<MergeInterval> {
    if samples.is_empty() {
        return Vec::new();
    }

    struct OpenJs {
        frame: u32,
        start: u64,
        last_end: u64,
        barrier_end: u64,
    }

    let mut out = Vec::new();
    let mut open: Vec<OpenJs> = Vec::new();
    let mut prev_end: Option<u64> = None;
    let mut trace_cursor = 0_usize;
    let mut active_trace: Vec<u64> = Vec::new();
    let mut next_seq = usize::MAX / 2;

    let mut flush_from = |open: &mut Vec<OpenJs>, from_depth: usize| {
        for item in open.drain(from_depth..) {
            let end = item.last_end.min(item.barrier_end);
            if end > item.start {
                next_seq = next_seq.saturating_add(1);
                out.push(MergeInterval {
                    start: item.start,
                    end,
                    frame: item.frame,
                    is_js: true,
                    seq: next_seq,
                });
            }
        }
    };

    for sample in samples {
        let start = to_rel_ns(sample.start_ns, min_ns);
        let end = to_rel_ns(sample.end_ns, min_ns);
        if end <= start {
            continue;
        }

        // Advance active trace-event stack to `start`.
        while active_trace.last().is_some_and(|&te| te <= start) {
            active_trace.pop();
        }
        while trace_cursor < trace_spans.len() && trace_spans[trace_cursor].start <= start {
            let sp = &trace_spans[trace_cursor];
            trace_cursor += 1;
            if sp.end > start {
                while active_trace.last().is_some_and(|&te| te <= sp.start) {
                    active_trace.pop();
                }
                active_trace.push(sp.end);
            }
        }
        let enclosing_trace_end = active_trace.last().copied();

        if has_non_idle_work && sample.is_idle {
            flush_from(&mut open, 0);
            prev_end = Some(end);
            continue;
        }
        if sample.is_program {
            if enclosing_trace_end.is_some() {
                // A Blink/Chromium trace event (e.g. Layout, Paint, RunTask) already explains
                // this C++ interval. Keep open JS frames alive if their enclosing trace event
                // hasn't ended yet, so synchronous DOM calls like Layout nest cleanly under JS.
                if let Some(first_barrier) = open.first().map(|o| o.barrier_end)
                    && start >= first_barrier
                {
                    flush_from(&mut open, 0);
                }
                prev_end = Some(end);
                continue;
            }
            // Outside any enclosing trace event, `(program)` only covers unexplained C++
            // time before the next Blink/Chromium trace event starts so it never wraps
            // `RunTask` / `Paint` / `Layout` as a parent frame.
            flush_from(&mut open, 0);
            let next_trace_start = trace_spans
                .get(trace_cursor)
                .map_or(u64::MAX, |sp| sp.start);
            let clamped_end = end.min(next_trace_start);
            if clamped_end > start
                && let Some(&frame) = sample.frames.last()
            {
                open.push(OpenJs {
                    frame,
                    start,
                    last_end: clamped_end,
                    barrier_end: clamped_end,
                });
                flush_from(&mut open, 0);
            }
            prev_end = Some(end);
            continue;
        }

        // Break JS continuity if there was an idle gap or barrier crossing.
        let gap = prev_end.is_some_and(|pe| start > pe);
        if gap {
            flush_from(&mut open, 0);
        }

        let mut common = 0;
        let max_common = open.len().min(sample.frames.len());
        while common < max_common
            && open[common].frame == sample.frames[common]
            && start < open[common].barrier_end
        {
            common += 1;
        }
        flush_from(&mut open, common);

        for item in &mut open {
            item.last_end = end.min(item.barrier_end);
        }
        let barrier = enclosing_trace_end.unwrap_or(u64::MAX);
        for &frame in &sample.frames[common..] {
            open.push(OpenJs {
                frame,
                start,
                last_end: end.min(barrier),
                barrier_end: barrier,
            });
        }
        prev_end = Some(end);
    }

    flush_from(&mut open, 0);
    out
}

fn emit_sweepline_samples(
    trace: &mut Trace,
    thread_id: u32,
    mut spans: Vec<MergeInterval>,
) -> Result<u64, Error> {
    if spans.is_empty() {
        return Ok(0);
    }
    spans.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| b.end.cmp(&a.end))
            .then_with(|| a.is_js.cmp(&b.is_js))
            .then_with(|| a.seq.cmp(&b.seq))
    });

    struct Active {
        end: u64,
        frame: u32,
        is_js: bool,
    }

    let mut active: Vec<Active> = Vec::new();
    let mut frame_buf: Vec<u32> = Vec::new();
    let mut cursor = 0_u64;
    let mut max_end = 0_u64;

    let flush_until = |trace: &mut Trace,
                       active: &mut Vec<Active>,
                       frame_buf: &mut Vec<u32>,
                       cursor: &mut u64,
                       max_end: &mut u64,
                       target: u64|
     -> Result<(), Error> {
        while let Some(top_end) = active.last().map(|a| a.end) {
            if top_end > target {
                break;
            }
            if top_end > *cursor {
                frame_buf.clear();
                frame_buf.extend(active.iter().map(|a| a.frame));
                trace.add_or_coalesce_sample(thread_id, frame_buf, *cursor, top_end - *cursor)?;
                *cursor = top_end;
                *max_end = (*max_end).max(top_end);
            }
            while active.last().is_some_and(|a| a.end <= top_end) {
                active.pop();
            }
        }
        if target < u64::MAX && target > *cursor {
            if !active.is_empty() {
                frame_buf.clear();
                frame_buf.extend(active.iter().map(|a| a.frame));
                trace.add_or_coalesce_sample(thread_id, frame_buf, *cursor, target - *cursor)?;
                *max_end = (*max_end).max(target);
            }
            *cursor = target;
        }
        Ok(())
    };

    for mut span in spans {
        if span.end <= span.start {
            continue;
        }
        flush_until(
            trace,
            &mut active,
            &mut frame_buf,
            &mut cursor,
            &mut max_end,
            span.start,
        )?;
        if let Some(top) = active.last()
            && span.end > top.end
        {
            if !span.is_js {
                // Blink trace event started inside JS and finishes slightly past the last JS
                // sample: extend intervening JS frames up to the enclosing trace event bound.
                let enclosing_trace_end = active
                    .iter()
                    .rev()
                    .find(|a| !a.is_js)
                    .map_or(u64::MAX, |a| a.end);
                span.end = span.end.min(enclosing_trace_end);
                for item in active.iter_mut().rev() {
                    if !item.is_js {
                        break;
                    }
                    if item.end < span.end {
                        item.end = span.end;
                    }
                }
            } else {
                span.end = top.end;
            }
        }
        if span.end > span.start && active.len() < MAX_DEPTH {
            active.push(Active {
                end: span.end,
                frame: span.frame,
                is_js: span.is_js,
            });
        }
    }

    flush_until(
        trace,
        &mut active,
        &mut frame_buf,
        &mut cursor,
        &mut max_end,
        u64::MAX,
    )?;
    Ok(max_end)
}

fn to_rel_ns(ts_ns: i128, min_ns: i128) -> u64 {
    let diff = ts_ns.saturating_sub(min_ns);
    if diff <= 0 {
        0
    } else {
        u64::try_from(diff).unwrap_or(u64::MAX)
    }
}

fn zero_based_pos(value: Option<i64>) -> Option<u32> {
    let n = value?;
    if n < 0 {
        None
    } else {
        u32::try_from(n).ok().map(|v| v.saturating_add(1))
    }
}

fn one_based_pos(value: Option<i64>) -> Option<u32> {
    let n = value?;
    if n <= 0 { None } else { u32::try_from(n).ok() }
}

fn is_devtools_event(cat: &str, name: &str) -> bool {
    if name == "ThreadControllerImpl::RunTask" {
        return false;
    }
    if cat.contains("devtools.timeline") || cat.contains("blink.user_timing") {
        return true;
    }
    matches!(
        name,
        "RunMicrotasks"
            | "v8.callFunction"
            | "v8.run"
            | "v8.compile"
            | "v8.compileModule"
            | "v8.evaluateModule"
            | "v8.wasm.compiledModule"
            | "v8.wasm.detailedDecode"
            | "MajorGC"
            | "MinorGC"
            | "GCEvent"
            | "GPUTask"
    )
}

fn is_chromium_noise(name: &str) -> bool {
    matches!(
        name,
        "ThreadControllerImpl::RunTask"
            | "V8.BytecodeBudgetInterrupt"
            | "V8.BytecodeBudgetInterruptWithStackCheck"
            | "V8.StackGuard"
            | "V8.HandleInterrupts"
            | "V8.InvokeApiInterruptCallbacks"
            | "SimpleWatcher::OnHandleReady"
            | "Receive mojo message"
            | "Receive mojo reply"
            | "Closed mojo endpoint"
            | "EpollEvent"
            | "BlinkScheduler_PerformMicrotaskCheckpoint"
    )
}

fn is_meaningful_aux_event(name: &str) -> bool {
    !matches!(
        name,
        "RunTask"
            | "ThreadControllerImpl::RunTask"
            | "V8.GC_TIME_TO_SAFEPOINT"
            | "V8.GC_HEAP_ENSURE_SWEEPING_COMPLETED"
    )
}

fn build_span_label(event: &RawEvent) -> SpanLabel {
    let mut name = event.name.clone();
    let mut file = None;
    let mut line = None;
    let mut column = None;

    if let Some(args) = &event.args {
        if let Some(data) = &args.data {
            if event.name == "EventDispatch"
                && let Some(ev_type) = data.event_type.as_deref().filter(|s| !s.is_empty())
            {
                name = format!("Event: {ev_type}");
            } else if event.name == "FunctionCall"
                && let Some(fn_name) = data.function_name.as_deref().filter(|s| !s.is_empty())
            {
                name = format!("FunctionCall ({fn_name})");
            }
            if let Some(url) = data.url.as_deref().filter(|s| !s.is_empty()) {
                file = Some(url.to_string());
            }
            // Blink trace event `args.data.lineNumber` / `columnNumber` are 1-based.
            line = one_based_pos(data.line_number);
            column = one_based_pos(data.column_number);
        }
        if file.is_none()
            && let Some(bd) = &args.begin_data
            && let Some(url) = bd.url.as_deref().filter(|s| !s.is_empty())
        {
            file = Some(url.to_string());
            if line.is_none() {
                line = one_based_pos(bd.start_line);
            }
        }
        if file.is_none()
            && let Some(url) = args.url.as_deref().filter(|s| !s.is_empty())
        {
            file = Some(url.to_string());
        }
        if line.is_none() {
            line = one_based_pos(args.line_number);
        }
        if column.is_none() {
            column = one_based_pos(args.column_number);
        }
    }

    SpanLabel {
        name,
        cat: event.cat.clone(),
        file,
        line,
        column,
    }
}

fn intern_span_frame(trace: &mut Trace, label: &SpanLabel, is_chromium: bool) -> u32 {
    let (runtime, module) = if is_chromium {
        classify_devtools_event(&label.cat, &label.name)
    } else {
        let module = if label.cat.is_empty() {
            None
        } else {
            Some(label.cat.clone())
        };
        (Runtime::Native, module)
    };
    trace.intern_normalized(ViewFrame {
        name: label.name.clone(),
        file: label.file.clone(),
        line: label.line,
        column: label.column,
        runtime,
        module,
        address: None,
        system: false,
    })
}

fn classify_devtools_event(cat: &str, name: &str) -> (Runtime, Option<String>) {
    if cat.contains("blink.user_timing") {
        return (Runtime::Browser, Some("User Timing".to_string()));
    }
    if name.starts_with("Event: ")
        || name.starts_with("FunctionCall")
        || matches!(
            name,
            "EvaluateScript"
                | "EvaluateModule"
                | "TimerFire"
                | "FireAnimationFrame"
                | "FireIdleCallback"
                | "RunMicrotasks"
                | "HandlePostMessage"
                | "v8.compile"
                | "v8.compileModule"
                | "v8.evaluateModule"
                | "v8.callFunction"
                | "v8.run"
                | "v8.parseOnBackground"
                | "CompileScript"
                | "CompileModule"
                | "XHRReadyStateChange"
                | "XHRLoad"
        )
    {
        return (Runtime::Browser, Some("Scripting".to_string()));
    }
    if matches!(
        name,
        "UpdateLayoutTree"
            | "Layout"
            | "RecalculateStyles"
            | "ScheduleStyleRecalculation"
            | "InvalidateLayout"
            | "HitTest"
            | "PrePaint"
            | "Layerize"
            | "ResizeObserver"
            | "IntersectionObserver"
    ) {
        return (Runtime::Browser, Some("Rendering".to_string()));
    }
    if matches!(
        name,
        "Paint"
            | "PaintImage"
            | "Decode Image"
            | "Resize Image"
            | "CompositeLayers"
            | "Commit"
            | "UpdateLayer"
            | "UpdateLayerTree"
            | "RasterTask"
            | "Rasterize"
            | "DrawFrame"
            | "ActivateLayerTree"
    ) {
        return (Runtime::Browser, Some("Painting".to_string()));
    }
    if matches!(
        name,
        "ParseHTML"
            | "ParseAuthorStyleSheet"
            | "ResourceSendRequest"
            | "ResourceReceiveResponse"
            | "ResourceReceivedData"
            | "ResourceFinish"
    ) {
        return (Runtime::Browser, Some("Loading".to_string()));
    }
    if matches!(name, "MinorGC" | "MajorGC" | "GCEvent")
        || name.starts_with("V8.GC")
        || cat.contains("v8.gc")
    {
        return (Runtime::Browser, Some("GC".to_string()));
    }
    if name == "GPUTask" {
        return (Runtime::Browser, Some("GPU".to_string()));
    }
    (Runtime::Browser, Some("System".to_string()))
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use serde_json::json;

    use crate::diff::{DiffQuery, diff_aggregate, load_diff};
    use crate::trace::{Query, TrackKind, WeightKind, aggregate, flamechart, load_trace};

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn realistic_devtools_trace_json() -> String {
        let huge_screenshot = "A".repeat(4096);
        let events = vec![
            json!({"pid": 10, "tid": 1, "ts": 0, "ph": "M", "cat": "__metadata", "name": "process_name", "args": {"name": "Browser"}}),
            json!({"pid": 10, "tid": 1, "ts": 0, "ph": "M", "cat": "__metadata", "name": "thread_name", "args": {"name": "CrBrowserMain"}}),
            json!({"pid": 20, "tid": 100, "ts": 0, "ph": "M", "cat": "__metadata", "name": "process_name", "args": {"name": "Renderer"}}),
            json!({"pid": 20, "tid": 100, "ts": 0, "ph": "M", "cat": "__metadata", "name": "thread_name", "args": {"name": "CrRendererMain"}}),
            json!({"pid": 20, "tid": 101, "ts": 0, "ph": "M", "cat": "__metadata", "name": "thread_name", "args": {"name": "DedicatedWorker thread"}}),
            json!({"pid": 20, "tid": 200, "ts": 0, "ph": "M", "cat": "__metadata", "name": "thread_name", "args": {"name": "v8:ProfEvntProc"}}),
            json!({"pid": 10, "tid": 1, "ts": 100_000, "ph": "I", "cat": "disabled-by-default-devtools.timeline", "name": "TracingStartedInBrowser", "args": {"data": {"frameTreeNodeId": 1}}}),
            json!({"pid": 10, "tid": 1, "ts": 100_500, "dur": 4000, "ph": "X", "cat": "disabled-by-default-devtools.timeline", "name": "RunTask", "args": {}}),
            json!({"pid": 20, "tid": 100, "ts": 101_000, "ph": "O", "cat": "disabled-by-default-devtools.screenshot", "name": "Screenshot", "args": {"snapshot": huge_screenshot}}),
            json!({"pid": 20, "tid": 100, "ts": 100_000, "dur": 50_000, "ph": "X", "cat": "disabled-by-default-devtools.timeline", "name": "RunTask", "args": {}}),
            json!({"pid": 20, "tid": 100, "ts": 100_000, "dur": 50_000, "ph": "X", "cat": "toplevel", "name": "ThreadControllerImpl::RunTask", "args": {}}),
            json!({"pid": 20, "tid": 100, "ts": 102_000, "dur": 40_000, "ph": "X", "cat": "devtools.timeline", "name": "EvaluateScript", "args": {"data": {"url": "https://app.test/main.js", "lineNumber": 1, "columnNumber": 1}}}),
            json!({"pid": 20, "tid": 100, "ts": 112_000, "dur": 5_000, "ph": "X", "cat": "devtools.timeline", "name": "Layout", "args": {}}),
            json!({"pid": 20, "tid": 100, "ts": 120_000, "dur": 500, "ph": "X", "cat": "v8.execute", "name": "V8.BytecodeBudgetInterrupt", "args": {}}),
            json!({"pid": 20, "tid": 100, "ts": 130_000, "ph": "B", "cat": "devtools.timeline,v8", "name": "MajorGC", "args": {}}),
            json!({"pid": 20, "tid": 100, "ts": 132_000, "ph": "E", "cat": "devtools.timeline,v8", "name": "MajorGC", "args": {}}),
            json!({"pid": 20, "tid": 100, "ts": 144_000, "dur": 4_000, "ph": "X", "cat": "devtools.timeline", "name": "Paint", "args": {}}),
            json!({"pid": 20, "tid": 100, "ts": 152_000, "dur": 6_000, "ph": "X", "cat": "devtools.timeline", "name": "EventDispatch", "args": {"data": {"type": "click"}}}),
            json!({"pid": 20, "tid": 100, "ts": 153_000, "dur": 4_000, "ph": "X", "cat": "devtools.timeline", "name": "FunctionCall", "args": {"data": {"functionName": "onClick", "url": "https://app.test/main.js", "lineNumber": 42, "columnNumber": 3}}}),
            json!({"pid": 20, "tid": 100, "ts": 159_000, "ph": "B", "cat": "devtools.timeline", "name": "UnclosedAtEnd", "args": {}}),
            json!({"pid": 20, "tid": 100, "ts": 100_000, "ph": "P", "cat": "disabled-by-default-v8.cpu_profiler", "name": "Profile", "id": "0x1", "args": {"data": {"startTime": 100_000}}}),
            json!({"pid": 20, "tid": 200, "ts": 125_000, "ph": "P", "cat": "disabled-by-default-v8.cpu_profiler", "name": "ProfileChunk", "id": "0x1", "args": {
                "data": {
                    "cpuProfile": {
                        "nodes": [
                            {"id": 1, "callFrame": {"functionName": "(root)", "scriptId": 0, "url": "", "lineNumber": -1, "columnNumber": -1}},
                            {"id": 2, "parent": 1, "callFrame": {"functionName": "", "scriptId": 5, "url": "https://app.test/main.js", "lineNumber": 0, "columnNumber": 0}},
                            {"id": 3, "parent": 2, "callFrame": {"functionName": "computeHeavy", "scriptId": 5, "url": "https://app.test/main.js", "lineNumber": 9, "columnNumber": 2}},
                            {"id": 4, "parent": 1, "callFrame": {"functionName": "(program)", "scriptId": 0, "url": "", "lineNumber": -1, "columnNumber": -1}}
                        ],
                        "samples": [2, 2, 3, 3]
                    },
                    "timeDeltas": [4_000, 8_000, 8_000, 10_000]
                }
            }}),
            json!({"pid": 20, "tid": 200, "ts": 146_000, "ph": "P", "cat": "disabled-by-default-v8.cpu_profiler", "name": "ProfileChunk", "id": "0x1", "args": {
                "data": {
                    "cpuProfile": {
                        "nodes": [],
                        "samples": [3, 4]
                    },
                    "timeDeltas": [10_000, 2_000]
                }
            }}),
            json!({"pid": 20, "tid": 200, "ts": 150_000, "ph": "P", "cat": "disabled-by-default-v8.cpu_profiler", "name": "ProfileChunk", "id": "0x1", "args": {
                "data": {
                    "endTime": 146_000
                }
            }}),
            json!({"pid": 20, "tid": 101, "ts": 110_000, "ph": "P", "cat": "disabled-by-default-v8.cpu_profiler", "name": "Profile", "id": "0x2", "args": {"data": {"startTime": 110_000}}}),
            json!({"pid": 20, "tid": 101, "ts": 130_000, "ph": "P", "cat": "disabled-by-default-v8.cpu_profiler", "name": "ProfileChunk", "id": "0x2", "args": {
                "data": {
                    "cpuProfile": {
                        "nodes": [
                            {"id": 1, "callFrame": {"functionName": "(root)", "scriptId": 0}},
                            {"id": 2, "parent": 1, "callFrame": {"functionName": "workerSpin", "scriptId": 9, "url": "blob:null/abc-123", "lineNumber": 1, "columnNumber": 0}}
                        ],
                        "samples": [2, 2]
                    },
                    "timeDeltas": [2_000, 10_000]
                }
            }}),
            json!({"pid": 20, "tid": 101, "ts": 135_000, "ph": "P", "cat": "disabled-by-default-v8.cpu_profiler", "name": "ProfileChunk", "id": "0x2", "args": {"data": {"endTime": 132_000}}}),
        ];
        json!({
            "metadata": {
                "source": "DevTools",
                "startTime": "2026-12-09T12:02:37.000Z"
            },
            "traceEvents": events
        })
        .to_string()
    }

    #[test]
    fn devtools_object_profile_chunks_merge_with_blink_events_and_gz() {
        let json = realistic_devtools_trace_json();
        let plain = load_trace(json.as_bytes()).unwrap();
        let gz = load_trace(&gzip_bytes(json.as_bytes())).unwrap();
        let mut with_bom = b"\xEF\xBB\xBF".to_vec();
        with_bom.extend_from_slice(json.as_bytes());
        let bom = load_trace(&with_bom).unwrap();

        for trace in [&plain, &gz, &bom] {
            assert_eq!(trace.format, "chrome-trace");
            assert_eq!(trace.weight_kind, WeightKind::SampledTime);
            assert_eq!(trace.unit, "microseconds");
            assert!(trace.timeline.is_some());

            // Browser process without V8 profile and v8:ProfEvntProc are filtered out.
            let thread_names: Vec<&str> = trace.threads.iter().map(|t| t.name.as_str()).collect();
            assert_eq!(thread_names, vec!["Main", "Worker"]);
            assert!(trace.threads.iter().all(|t| t.kind == TrackKind::Thread));

            // No Chromium noise or unclosed B events.
            assert!(
                trace
                    .frames
                    .iter()
                    .all(|f| f.name != "ThreadControllerImpl::RunTask"
                        && f.name != "V8.BytecodeBudgetInterrupt"
                        && f.name != "UnclosedAtEnd")
            );

            // Check 0-based -> 1-based conversion for V8 ProfileChunk vs 1-based for Blink.
            let compute = trace
                .frames
                .iter()
                .find(|f| f.name == "computeHeavy")
                .unwrap();
            assert_eq!(compute.line, Some(10));
            assert_eq!(compute.column, Some(3));
            assert_eq!(compute.file.as_deref(), Some("https://app.test/main.js"));

            let fn_call = trace
                .frames
                .iter()
                .find(|f| f.name == "FunctionCall (onClick)")
                .unwrap();
            assert_eq!(fn_call.line, Some(42));
            assert_eq!(fn_call.column, Some(3));
            assert_eq!(fn_call.module.as_deref(), Some("Scripting"));

            let ev_click = trace
                .frames
                .iter()
                .find(|f| f.name == "Event: click")
                .unwrap();
            assert_eq!(ev_click.module.as_deref(), Some("Scripting"));

            let layout = trace.frames.iter().find(|f| f.name == "Layout").unwrap();
            assert_eq!(layout.module.as_deref(), Some("Rendering"));

            let paint = trace.frames.iter().find(|f| f.name == "Paint").unwrap();
            assert_eq!(paint.module.as_deref(), Some("Painting"));

            let gc = trace.frames.iter().find(|f| f.name == "MajorGC").unwrap();
            assert_eq!(gc.module.as_deref(), Some("GC"));

            // Verify exact duration conservation: RunTask (50ms) + EventDispatch (6ms) on Main,
            // plus Worker (20ms: 112ms..132ms) = 76ms total, zero double-counting!
            let main_tree = aggregate(
                trace,
                &Query {
                    threads: Some(vec![0]),
                    ..Query::default()
                },
            );
            assert_eq!(main_tree.total, 56_000_000);
            let run_task_node = main_tree
                .nodes
                .iter()
                .find(|n| trace.frames[n.frame as usize].name == "RunTask")
                .unwrap();
            assert_eq!(run_task_node.weight, 50_000_000);

            // Layout (112..117ms) must be nested inside (anonymous) -> EvaluateScript -> RunTask!
            let layout_node = main_tree
                .nodes
                .iter()
                .find(|n| trace.frames[n.frame as usize].name == "Layout")
                .unwrap();
            assert_eq!(layout_node.weight, 5_000_000);
            let mut chain = Vec::new();
            let mut cur = Some(layout_node.id);
            while let Some(id) = cur {
                let n = main_tree.nodes.iter().find(|x| x.id == id).unwrap();
                chain.push(trace.frames[n.frame as usize].name.as_str());
                cur = n.parent;
            }
            chain.reverse();
            assert_eq!(
                chain,
                vec!["RunTask", "EvaluateScript", "(anonymous)", "Layout"]
            );

            // Flame chart spans exist for both tracks and cover the full timeline.
            let fc = flamechart(trace, &Query::default(), 0, 10_000).unwrap();
            assert_eq!(fc.tracks.len(), 2);
            assert!(!fc.spans.is_empty());
            assert!(!fc.truncated);
        }

        // Plain vs gzipped traces produce zero diff.
        let gz_bytes = gzip_bytes(json.as_bytes());
        let diff = load_diff(json.as_bytes(), &gz_bytes).unwrap();
        let agg = diff_aggregate(&diff, &DiffQuery::default());
        assert_eq!(agg.baseline_total, agg.comparison_total);
        assert_eq!(agg.delta_total(), 0);
    }

    #[test]
    fn negative_time_deltas_stay_aligned_with_blink_events() {
        let trace_json = json!({
            "traceEvents": [
                {"pid": 1, "tid": 1, "ts": 0, "ph": "M", "cat": "__metadata", "name": "thread_name", "args": {"name": "CrRendererMain"}},
                {"pid": 1, "tid": 1, "ts": 100_000, "dur": 20_000, "ph": "X", "cat": "devtools.timeline", "name": "EvaluateScript", "args": {}},
                {"pid": 1, "tid": 1, "ts": 122_000, "dur": 3_000, "ph": "X", "cat": "devtools.timeline", "name": "Paint", "args": {}},
                {"pid": 1, "tid": 1, "ts": 100_000, "ph": "P", "cat": "disabled-by-default-v8.cpu_profiler", "name": "Profile", "id": "0x1", "args": {"data": {"startTime": 100_000}}},
                {"pid": 1, "tid": 1, "ts": 125_000, "ph": "P", "cat": "disabled-by-default-v8.cpu_profiler", "name": "ProfileChunk", "id": "0x1", "args": {
                    "data": {
                        "cpuProfile": {
                            "nodes": [
                                {"id": 1, "callFrame": {"functionName": "(root)", "scriptId": 0}},
                                {"id": 2, "parent": 1, "callFrame": {"functionName": "hotJs", "scriptId": 1, "url": "app.js", "lineNumber": 0, "columnNumber": 0}},
                                {"id": 3, "parent": 1, "callFrame": {"functionName": "(program)", "scriptId": 0}}
                            ],
                            // Signed timestamps relative to 100_000us:
                            // 105_000 (hotJs), 112_000 (hotJs), 108_000 (hotJs, -4000us!), 115_000 (hotJs), 120_000 ((program))
                            "samples": [2, 2, 2, 2, 3]
                        },
                        "timeDeltas": [5_000, 7_000, -4_000, 7_000, 5_000]
                    }
                }},
                {"pid": 1, "tid": 1, "ts": 125_000, "ph": "P", "cat": "disabled-by-default-v8.cpu_profiler", "name": "ProfileChunk", "id": "0x1", "args": {"data": {"endTime": 125_000}}}
            ]
        })
        .to_string();

        let trace = load_trace(trace_json.as_bytes()).unwrap();
        let tree = aggregate(&trace, &Query::default());
        // Paint must NOT have hotJs as a parent or child!
        let paint_node = tree
            .nodes
            .iter()
            .find(|n| trace.frames[n.frame as usize].name == "Paint")
            .unwrap();
        assert_eq!(paint_node.parent, None);
        assert_eq!(paint_node.weight, 3_000_000);
        assert_eq!(paint_node.self_weight, 3_000_000);

        let hot_node = tree
            .nodes
            .iter()
            .find(|n| trace.frames[n.frame as usize].name == "hotJs")
            .unwrap();
        assert_eq!(hot_node.weight, 15_000_000);
    }

    #[test]
    fn legacy_array_format_with_cpuprofile_children_links() {
        let trace_json = json!([
            {"pid": 1, "tid": 1, "ts": 0, "ph": "M", "cat": "__metadata", "name": "thread_name", "args": {"name": "CrRendererMain"}},
            {"pid": 1, "tid": 1, "ts": 50_000, "ph": "I", "cat": "disabled-by-default-v8.cpu_profiler", "name": "CpuProfile", "args": {
                "data": {
                    "cpuProfile": {
                        "startTime": 50_000,
                        "endTime": 55_000,
                        "nodes": [
                            {"id": 1, "callFrame": {"functionName": "(root)", "scriptId": "0"}, "children": [2]},
                            {"id": 2, "callFrame": {"functionName": "outer", "scriptId": "1", "url": "legacy.js", "lineNumber": 4, "columnNumber": 1}, "children": [3]},
                            {"id": 3, "callFrame": {"functionName": "inner", "scriptId": "1", "url": "legacy.js", "lineNumber": 9, "columnNumber": 2}, "children": []}
                        ],
                        "samples": [3, 3],
                        "timeDeltas": [1_000, 2_000]
                    }
                }
            }}
        ])
        .to_string();

        let trace = load_trace(trace_json.as_bytes()).unwrap();
        assert_eq!(trace.format, "chrome-trace");
        assert_eq!(trace.threads[0].name, "Main");
        let tree = aggregate(&trace, &Query::default());
        assert_eq!(tree.total, 4_000_000);
        let inner = tree
            .nodes
            .iter()
            .find(|n| trace.frames[n.frame as usize].name == "inner")
            .unwrap();
        let parent = tree
            .nodes
            .iter()
            .find(|n| Some(n.id) == inner.parent)
            .unwrap();
        assert_eq!(trace.frames[parent.frame as usize].name, "outer");
    }

    #[test]
    fn pure_trace_events_and_generic_tracing_chrome_load_cleanly() {
        // Generic non-Chromium trace (e.g. tracing-chrome / perfetto export).
        let generic = json!([
            {"pid": 7, "tid": 42, "ts": 0, "ph": "M", "cat": "__metadata", "name": "thread_name", "args": {"name": "tokio-worker"}},
            {"pid": 7, "tid": 42, "ts": 1_000, "dur": 10_000, "ph": "X", "cat": "http", "name": "handle_request"},
            {"pid": 7, "tid": 42, "ts": 2_000, "dur": 6_000, "ph": "X", "cat": "db", "name": "query_sql"},
            {"pid": 7, "tid": 42, "ts": 3_000, "ph": "B", "cat": "codec", "name": "decode_row"},
            {"pid": 7, "tid": 42, "ts": 5_000, "ph": "E", "cat": "codec", "name": "decode_row"}
        ])
        .to_string();

        let trace = load_trace(generic.as_bytes()).unwrap();
        assert_eq!(trace.format, "chrome-trace");
        assert_eq!(trace.threads.len(), 1);
        assert_eq!(trace.threads[0].name, "tokio-worker");
        let tree = aggregate(&trace, &Query::default());
        assert_eq!(tree.total, 10_000_000);
        let decode = tree
            .nodes
            .iter()
            .find(|n| trace.frames[n.frame as usize].name == "decode_row")
            .unwrap();
        assert_eq!(decode.weight, 2_000_000);
        let query = tree
            .nodes
            .iter()
            .find(|n| Some(n.id) == decode.parent)
            .unwrap();
        assert_eq!(trace.frames[query.frame as usize].name, "query_sql");
        assert_eq!(query.weight, 6_000_000);
    }

    #[test]
    fn electron_browser_process_with_v8_profile_is_preserved() {
        let trace_json = json!({
            "traceEvents": [
                {"pid": 10, "tid": 1, "ts": 0, "ph": "M", "cat": "__metadata", "name": "process_name", "args": {"name": "Browser"}},
                {"pid": 10, "tid": 1, "ts": 0, "ph": "M", "cat": "__metadata", "name": "thread_name", "args": {"name": "CrBrowserMain"}},
                {"pid": 10, "tid": 1, "ts": 10_000, "ph": "P", "cat": "disabled-by-default-v8.cpu_profiler", "name": "Profile", "id": "0x1", "args": {"data": {"startTime": 10_000}}},
                {"pid": 10, "tid": 1, "ts": 15_000, "ph": "P", "cat": "disabled-by-default-v8.cpu_profiler", "name": "ProfileChunk", "id": "0x1", "args": {
                    "data": {
                        "cpuProfile": {
                            "nodes": [
                                {"id": 1, "callFrame": {"functionName": "(root)", "scriptId": 0}},
                                {"id": 2, "parent": 1, "callFrame": {"functionName": "electronMain", "scriptId": 1, "url": "node:electron/js2c/browser_init", "lineNumber": 0, "columnNumber": 0}}
                            ],
                            "samples": [2, 2]
                        },
                        "timeDeltas": [1_000, 4_000]
                    }
                }}
            ]
        })
        .to_string();

        let trace = load_trace(trace_json.as_bytes()).unwrap();
        assert_eq!(trace.threads.len(), 1);
        assert_eq!(trace.threads[0].name, "Browser");
        assert!(trace.frames.iter().any(|f| f.name == "electronMain"));
    }

    #[test]
    fn non_chrome_formats_and_empty_traces_behave_correctly() {
        // Gzipped .cpuprofile falls through cleanly.
        let cpuprofile = json!({
            "nodes": [
                {"id": 1, "callFrame": {"functionName": "(root)", "scriptId": "0", "url": "", "lineNumber": -1, "columnNumber": -1}, "children": [2]},
                {"id": 2, "callFrame": {"functionName": "work", "scriptId": "1", "url": "a.js", "lineNumber": 0, "columnNumber": 0}, "children": []}
            ],
            "startTime": 0,
            "endTime": 2000,
            "samples": [2, 2],
            "timeDeltas": [1000, 1000]
        })
        .to_string();
        let loaded_cpu = load_trace(&gzip_bytes(cpuprofile.as_bytes())).unwrap();
        assert_eq!(loaded_cpu.format, "cpuprofile");

        // Gzipped speedscope falls through cleanly.
        let speedscope = json!({
            "$schema": "https://www.speedscope.app/file-format-schema.json",
            "shared": {"frames": [{"name": "main"}]},
            "profiles": [{
                "type": "sampled",
                "name": "main",
                "unit": "none",
                "startValue": 0,
                "endValue": 1,
                "samples": [[0]],
                "weights": [1]
            }]
        })
        .to_string();
        let loaded_ss = load_trace(&gzip_bytes(speedscope.as_bytes())).unwrap();
        assert_eq!(loaded_ss.format, "speedscope");

        // Collapsed file starting with `[` must NOT be misdetected as JSON array.
        let collapsed = load_trace(b"[node] main;[node] leaf 5\n").unwrap();
        assert_eq!(collapsed.format, "collapsed");

        // Empty Chrome traces load cleanly with no timeline (matching empty .cpuprofile).
        for empty_raw in [&br#"{"traceEvents": []}"#[..], &b"[]"[..]] {
            let empty = load_trace(empty_raw).unwrap();
            assert_eq!(empty.format, "chrome-trace");
            assert!(empty.timeline.is_none());
            assert_eq!(empty.total_weight(), 0);
            assert!(empty.timeline_disabled.is_some());
        }

        // Malformed Chrome traces fail clearly.
        assert!(load_trace(br#"{"traceEvents": ["#).is_err());
        assert!(load_trace(b"[{\"name\": \"a\"").is_err());
    }
}
