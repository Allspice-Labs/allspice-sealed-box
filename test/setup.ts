import { setLogSink } from "../src/log.ts";

// Keep test output quiet; tests that inspect log lines install their own sink.
setLogSink(() => {});
