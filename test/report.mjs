// One place that turns a fixture into a report, so the parity test, the golden writer and the CLI agree.
import { readFileSync, readdirSync } from "node:fs";
import { DOMParser } from "@xmldom/xmldom";

export const FIXTURES = new URL("./fixtures/", import.meta.url);
export const GOLDEN = new URL("./golden/", import.meta.url);
export const fixtureNames = () =>
  readdirSync(FIXTURES).filter((f) => /\.(json|xml)$/.test(f)).sort();
export const parseXml = (s) => new DOMParser().parseFromString(s, "application/xml");
export const reportOf = (checkSbom, name) =>
  checkSbom(readFileSync(new URL(name, FIXTURES), "utf8"), parseXml);
