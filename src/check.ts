/* eslint-disable @typescript-eslint/no-explicit-any -- untrusted JSON/XML input is
   read through the narrowing helpers below (arr, str, isEmail, isUrl, isUri). */
/* SBOM check against BSI TR-03183-2 v2.1.0 (new 07.11.2026, plan sbom-checker-nov07).

   Runs in the visitor's browser and in node --test. It never sends anything
   anywhere: the caller hands in the file text, this module returns counts.

   Rules, read 07.11.2026 in BSI-TR-03183-2_v2_1_0.pdf (sha256 dda0ccd9…):
   - § 4 formats (CycloneDX >= 1.6, SPDX >= 3.0.1); § 7 an SBOM compliant at its
     delivery stays compliant, v2.0.0 (CycloneDX >= 1.5, SPDX >= 2.2.1) was
     usable until six months after v2.1.0 of 20.08.2025.
   - § 3.2.2 logical components and § 3.2.5 referenced components need fewer
     fields than a fully described component (§ 5.2.2).
   - Tables 2-5 (fields) and Tables 8-11 (where CycloneDX 1.6 / SPDX 3.0.1 carry
     them). For SPDX 3 the TR prints three spellings that are not the SPDX
     3.0.1 model's (SourceArtifact, packageURL, binaryArtifact as a File
     property); both spellings are accepted (spdx-model.ttl).
   A value counts only if it is a real value: an e-mail that is an e-mail, a
   URL that parses, a SHA-512 of 128 hex digits, a licence other than
   NOASSERTION/NONE, a completeness other than not_specified.
   SPDX 2.x is not in the TR's mapping; its mapping here is ours and the report
   says so.

   § 6.1 (added 16.12.2026): every licence value is an SPDX licence identifier or
   expression from the SPDX licence list (generated block below), a
   LicenseRef-<entity>-… (§ 6.1 no. 2 and 3, ScanCode's included), or it fails.
   A licence given only as a name or as text is present but not an identifier
   (§ 6.1 no. 1), shown apart because the fix is to name it, not to find it.

   Scope, said in the report: format version, the data fields of § 5.2 and the
   § 6.1 identifiers. Not checked: schema validity, § 5.1 depth, whether a
   LicenseRef is defined in the document, licence-text matching (Annex C). */

export type FieldId =
  | "creator"
  | "name"
  | "version"
  | "filename"
  | "dependencies"
  | "completeness"
  | "licenceConcluded"
  | "hash"
  | "executable"
  | "archive"
  | "structured"
  | "sourceUri"
  | "deployableUri"
  | "identifiers"
  | "licenceDeclared";

export const REQUIRED_FIELDS: FieldId[] = [
  "creator",
  "name",
  "version",
  "filename",
  "dependencies",
  "completeness",
  "licenceConcluded",
  "hash",
  "executable",
  "archive",
  "structured",
];
export const ADDITIONAL_FIELDS: FieldId[] = [
  "sourceUri",
  "deployableUri",
  "identifiers",
  "licenceDeclared",
];

/** TR § 3.2: which fields a component must carry depends on what it is. */
export type Role = "full" | "logical" | "referenced";
const ROLE_FIELDS: Record<Role, Set<FieldId>> = {
  full: new Set([...REQUIRED_FIELDS, ...ADDITIONAL_FIELDS]),
  // § 3.2.2: creator, name, version, dependencies, distribution licences,
  // other identifiers, original licences.
  logical: new Set<FieldId>([
    "creator",
    "name",
    "version",
    "dependencies",
    "completeness",
    "licenceConcluded",
    "identifiers",
    "licenceDeclared",
  ]),
  // § 3.2.5: creator, name, version taken from the referenced BOM.
  referenced: new Set<FieldId>(["creator", "name", "version"]),
};

export type SbomFieldId = "sbomCreator" | "timestamp" | "sbomUri";

export type ComponentFieldResult = {
  id: FieldId;
  kind: "required" | "additional";
  present: number;
  /** Components the field applies to (by role). */
  total: number;
  missing: string[];
  notApplicable?: boolean;
  /** Components that carry the information where the TR does not map it. */
  elsewhere?: number;
  /** Executable/archive in SPDX 3: stated by the absence of a purpose (TR Table 9). */
  derived?: boolean;
};

export type SbomFieldResult = {
  id: SbomFieldId;
  kind: "required" | "additional";
  ok: boolean;
  value?: string;
  elsewhere?: boolean;
};

/** § 6.1: why a licence value is not an SPDX identifier or expression. */
export type LicenceProblem =
  | "name" // a licence name where the identifier belongs
  | "text" // licence text only
  | "unknown" // an identifier the SPDX list does not have
  | "exception" // an exception from the SPDX list used as a licence (needs WITH)
  | "syntax" // not a well-formed SPDX expression
  | "url" // only a URL to the licence
  | "placeholder"; // "UNKNOWN", "Other", "See LICENSE": no licence stated

export type LicenceIdResult = {
  listVersion: string;
  /** Components with at least one licence value other than NOASSERTION/NONE. */
  total: number;
  /** ... whose every licence value is an SPDX identifier, expression or LicenseRef. */
  valid: number;
  /** Invalid components whose licence is there, as a name, text or URL only. */
  elsewhere: number;
  /** Valid components that use an identifier the SPDX list marks deprecated. */
  deprecated: number;
  invalid: {
    label: string;
    /** suggest: the SPDX ids whose seeAlso URL is the licence URL the SBOM gives. */
    values: { value: string; problem: LicenceProblem; suggest?: string[] }[];
  }[];
};

export type Report = {
  format: "cyclonedx" | "spdx3" | "spdx2";
  encoding: "json" | "xml";
  version: string;
  /** § 4: CycloneDX >= 1.6 or SPDX >= 3.0.1. */
  versionOk: boolean;
  /** § 7: created while v2.0.0 was still usable and meets its minimum version. */
  legacyOk: boolean;
  ownMapping: boolean;
  primary?: string;
  sbomFields: SbomFieldResult[];
  componentCount: number;
  roles: Record<Role, number>;
  /** SPDX 3 source packages, shown as source evidence, not as components. */
  sourceArtifacts: number;
  /** Element types seen when no component was recognised (SPDX 3). */
  seenTypes?: string[];
  componentFields: ComponentFieldResult[];
  components: { label: string; role: Role; missing: FieldId[] }[];
  licenceIds: LicenceIdResult;
};

export type CheckResult =
  { ok: true; report: Report } | { ok: false; error: string };

/* ------------------------------------------------------------------ helpers */

const arr = (v: any): any[] => (Array.isArray(v) ? v : v == null ? [] : [v]);
const str = (v: any): string => (typeof v === "string" ? v.trim() : "");
const hasText = (v: any) => str(v).length > 0;
const isEmail = (v: any) => /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(str(v));
const isUrl = (v: any) => {
  try {
    const u = new URL(str(v));
    return (
      (u.protocol === "https:" || u.protocol === "http:") &&
      u.hostname.includes(".")
    );
  } catch {
    return false;
  }
};
const isUri = (v: any) =>
  /^[a-z][a-z0-9+.-]*:[^\s]+$/i.test(str(v)) && !/^\.+$/.test(str(v));
const isSha512 = (v: any) => /^[0-9a-f]{128}$/i.test(str(v));
const realLicence = (v: any) =>
  hasText(v) && !/^(NOASSERTION|NONE)$/i.test(str(v)) && !/^\.+$/.test(str(v));
/* A placeholder where a licence belongs states no licence. */
const LICENCE_PLACEHOLDER =
  /^(unknown|other|others|n\/?a|tbd|todo|undefined|null|see licen[cs]e( file)?|see licen[cs]e\.\w+|-+|\?+)$/i;
const licenceGiven = (v: any) =>
  realLicence(v) && !LICENCE_PLACEHOLDER.test(str(v));

function versionAtLeast(v: string, min: number[]): boolean {
  const parts = v.split(".").map((x) => parseInt(x, 10));
  for (let i = 0; i < min.length; i++) {
    const p = Number.isFinite(parts[i]) ? parts[i] : 0;
    if (p > min[i]) return true;
    if (p < min[i]) return false;
  }
  return true;
}

/* § 7: v2.1.0 was issued 20.08.2025; v2.0.0 stayed usable six months longer. */
const V200_UNTIL = Date.parse("2026-02-21T00:00:00Z");
function legacy(timestamp: string, version: string, min: number[]) {
  const t = Date.parse(timestamp);
  return (
    Number.isFinite(t) &&
    t < V200_UNTIL &&
    /^\d/.test(version) &&
    versionAtLeast(version, min)
  );
}

/* ---------------------------------------------- § 6.1 licence identifiers */

/* BEGIN generated by scripts/gen-spdx-licence-ids.mjs: SPDX license-list-data
   3.29.0 (2026-09-16T00:00:00Z), tag v3.29.0.
   json/licenses.json sha256 47d1cc681abe31166b342b6cc4aab13a6ba8ea5c48794697fe3bf8b1dbaf509a
   json/exceptions.json sha256 59ee7c150de521d635cbf9367b8cf543b8da6781ea3ac1c073d305524f84ada2
   708 licences, 32 deprecated, 86 exceptions, lower case;
   seeAlso URLs of 705 current licences, as given. */
export const SPDX_LIST_VERSION = "3.29.0";
const SPDX_LICENCES = `
0bsd 3d-slicer-1.0 aal abstyles adacore-doc adobe-2006 adobe-display-postscript adobe-glyph
adobe-utopia adsl advanced-cryptics-dictionary afl-1.1 afl-1.2 afl-2.0 afl-2.1 afl-3.0 afmparse
agpl-1.0-only agpl-1.0-or-later agpl-3.0-only agpl-3.0-or-later aladdin alglib-documentation
amd-newlib amdplpa aml aml-glslang ampas antlr-pd antlr-pd-fallback any-osi any-osi-perl-modules
apache-1.0 apache-1.1 apache-2.0 apafml apl-1.0 app-s2p apsl-1.0 apsl-1.1 apsl-1.2 apsl-2.0
arphic-1999 artistic-1.0 artistic-1.0-cl8 artistic-1.0-perl artistic-2.0 artistic-dist aspell-ru
aswf-digital-assets-1.0 aswf-digital-assets-1.1 atc-game baekmuk bahyph barr
bcrypt-solar-designer beerware bitstream-charter bitstream-vera bittorrent-1.0 bittorrent-1.1
blessing blueoak-1.0.0 boehm-gc boehm-gc-without-fee bola-1.1 borceux brian-gladman-2-clause
brian-gladman-3-clause brian-gladman-3-clause-no-conversion bsd-1-clause bsd-2-clause
bsd-2-clause-darwin bsd-2-clause-first-lines bsd-2-clause-patent bsd-2-clause-pkgconf-disclaimer
bsd-2-clause-pos-unchanged bsd-2-clause-views bsd-3-clause bsd-3-clause-acpica
bsd-3-clause-attribution bsd-3-clause-clear bsd-3-clause-flex bsd-3-clause-hp bsd-3-clause-lbnl
bsd-3-clause-modification bsd-3-clause-no-military-license bsd-3-clause-no-nuclear-license
bsd-3-clause-no-nuclear-license-2014 bsd-3-clause-no-nuclear-warranty bsd-3-clause-open-mpi
bsd-3-clause-openwebui bsd-3-clause-sun bsd-3-clause-tso bsd-4-clause bsd-4-clause-shortened
bsd-4-clause-uc bsd-4.3reno bsd-4.3tahoe bsd-advertising-acknowledgement bsd-ask-to-endorse
bsd-attribution-hpnd-disclaimer bsd-inferno-nettverk bsd-mark-modifications bsd-protection
bsd-source-alt-gpl bsd-source-beginning-file bsd-source-code bsd-source-code-no-disclaimer
bsd-systemics bsd-systemics-w3works bsl-1.0 buddy bugroff busl-1.1 bzip2-1.0.6 c-uda-1.0 cal-1.0
cal-1.0-combined-work-exception caldera caldera-no-preamble capec-tou catharon catosl-1.1
cc-by-1.0 cc-by-2.0 cc-by-2.5 cc-by-2.5-au cc-by-3.0 cc-by-3.0-at cc-by-3.0-au cc-by-3.0-de
cc-by-3.0-igo cc-by-3.0-nl cc-by-3.0-us cc-by-4.0 cc-by-nc-1.0 cc-by-nc-2.0 cc-by-nc-2.5
cc-by-nc-3.0 cc-by-nc-3.0-de cc-by-nc-3.0-igo cc-by-nc-4.0 cc-by-nc-nd-1.0 cc-by-nc-nd-2.0
cc-by-nc-nd-2.5 cc-by-nc-nd-3.0 cc-by-nc-nd-3.0-de cc-by-nc-nd-3.0-igo cc-by-nc-nd-4.0
cc-by-nc-sa-1.0 cc-by-nc-sa-2.0 cc-by-nc-sa-2.0-de cc-by-nc-sa-2.0-fr cc-by-nc-sa-2.0-uk
cc-by-nc-sa-2.5 cc-by-nc-sa-3.0 cc-by-nc-sa-3.0-de cc-by-nc-sa-3.0-igo cc-by-nc-sa-4.0
cc-by-nd-1.0 cc-by-nd-2.0 cc-by-nd-2.5 cc-by-nd-3.0 cc-by-nd-3.0-de cc-by-nd-4.0 cc-by-sa-1.0
cc-by-sa-2.0 cc-by-sa-2.0-uk cc-by-sa-2.1-jp cc-by-sa-2.5 cc-by-sa-3.0 cc-by-sa-3.0-at
cc-by-sa-3.0-de cc-by-sa-3.0-igo cc-by-sa-4.0 cc-pddc cc-pdm-1.0 cc-sa-1.0 cc0-1.0 cddl-1.0
cddl-1.1 cdl-1.0 cdla-permissive-1.0 cdla-permissive-2.0 cdla-sharing-1.0 cecill-1.0 cecill-1.1
cecill-2.0 cecill-2.1 cecill-b cecill-c cern-ohl-1.1 cern-ohl-1.2 cern-ohl-p-2.0 cern-ohl-s-2.0
cern-ohl-w-2.0 cfitsio check-cvs checkmk clartistic clips cmu-mach cmu-mach-nodoc cnri-jython
cnri-python cnri-python-gpl-compatible coil-1.0 community-spec-1.0 condor-1.1
copyleft-next-0.3.0 copyleft-next-0.3.1 cornell-lossless-jpeg cpal-1.0 cpl-1.0 cpol-1.02 cronyx
crossword cryptoswift crystalstacker cua-opl-1.0 cube curl cve-tou d-fsl-1.0 dec-3-clause
diffmark dl-de-by-2.0 dl-de-zero-2.0 doc docbook-dtd docbook-schema docbook-stylesheet
docbook-xml dotseqn drl-1.0 drl-1.1 dsdp dtoa dvipdfm ecl-1.0 ecl-2.0 efl-1.0 efl-2.0 egenix
elastic-2.0 entessa epics epl-1.0 epl-2.0 erlpl-1.1 esa-pl-permissive-2.4
esa-pl-strong-copyleft-2.4 esa-pl-weak-copyleft-2.4 etalab-2.0 eudatagrid eupl-1.0 eupl-1.1
eupl-1.2 eurosym fair fbm fdk-aac fdk-mpeg-h ferguson-twofish frameworx-1.0 freebsd-doc
freeimage fsfap fsfap-no-warranty-disclaimer fsful fsfullr fsfullrsd fsfullrwd fsl-1.1-alv2
fsl-1.1-mit ftl furuseth fwlw game-programming-gems gcr-docs gd generic-xts
gfdl-1.1-invariants-only gfdl-1.1-invariants-or-later gfdl-1.1-no-invariants-only
gfdl-1.1-no-invariants-or-later gfdl-1.1-only gfdl-1.1-or-later gfdl-1.2-invariants-only
gfdl-1.2-invariants-or-later gfdl-1.2-no-invariants-only gfdl-1.2-no-invariants-or-later
gfdl-1.2-only gfdl-1.2-or-later gfdl-1.3-invariants-only gfdl-1.3-invariants-or-later
gfdl-1.3-no-invariants-only gfdl-1.3-no-invariants-or-later gfdl-1.3-only gfdl-1.3-or-later
giftware gl2ps glide glulxe glwtpl gnuplot gpl-1.0-only gpl-1.0-or-later gpl-2.0-only
gpl-2.0-or-later gpl-3.0-only gpl-3.0-or-later graphics-gems gsoap-1.3b gtkbook gutmann
haskellreport hdf5 hdparm hidapi hippocratic-2.1 hippocratic-3.0-core hp-1986 hp-1989 hpnd
hpnd-dec hpnd-doc hpnd-doc-sell hpnd-export-us hpnd-export-us-acknowledgement
hpnd-export-us-modify hpnd-export2-us hpnd-fenneberg-livingston hpnd-inria-imag hpnd-intel
hpnd-kevlin-henney hpnd-markus-kuhn hpnd-merchantability-variant hpnd-mit-disclaimer hpnd-netrek
hpnd-pbmplus hpnd-sell-mit-disclaimer-xserver hpnd-sell-regexpr hpnd-sell-variant
hpnd-sell-variant-critical-systems hpnd-sell-variant-mit-disclaimer
hpnd-sell-variant-mit-disclaimer-rev hpnd-smc hpnd-uc hpnd-uc-export-us htmltidy
hyphen-bulgarian ibm-pibs icu iec-code-components-eula ijg ijg-short imagemagick imatix imlib2
info-zip informatica inner-net-2.0 innosetup intel intel-acpi interbase-1.0 ipa ipl-1.0 isc
isc-veillard iso-permission jam jasper-2.0 jove jpl-image jpnic json kastrup kazlib knuth-ctan
lal-1.2 lal-1.3 latex2e latex2e-translated-notice leptonica lgpl-2.0-only lgpl-2.0-or-later
lgpl-2.1-only lgpl-2.1-or-later lgpl-3.0-only lgpl-3.0-or-later lgpllr libpng libpng-1.6.35
libpng-2.0 libselinux-1.0 libtiff libutil-david-nugent liliq-p-1.1 liliq-r-1.1 liliq-rplus-1.1
linux-man-pages-1-para linux-man-pages-copyleft linux-man-pages-copyleft-2-para
linux-man-pages-copyleft-var linux-openib loop lpd-document lpl-1.0 lpl-1.02 lppl-1.0 lppl-1.1
lppl-1.2 lppl-1.3a lppl-1.3c lsof lucida-bitmap-fonts lzma-sdk-9.11-to-9.20 lzma-sdk-9.22
mackerras-3-clause mackerras-3-clause-acknowledgment magaz mailprio makeindex man2html
martin-birgmeier mcphee-slideshow metamail minpack mips miros mit mit-0 mit-advertising
mit-click mit-cmu mit-enna mit-feh mit-festival mit-khronos-old mit-modern-variant
mit-open-group mit-stk mit-testregex mit-wu mitnfa mmixware mmpl-1.0.1 motosoto mpeg-ssg
mpi-permissive mpich2 mpl-1.0 mpl-1.1 mpl-2.0 mpl-2.0-no-copyleft-exception mplus ms-lpl ms-pl
ms-rl mtll mulanpsl-1.0 mulanpsl-2.0 multics mup mvt-1.1 naist-2003 nasa-1.3 naumen nbpl-1.0
ncbi-pd ncgl-uk-2.0 ncl ncsa netcdf newsletr ngpl ngrep nicta-1.0 nist-pd nist-pd-fallback
nist-pd-tnt nist-software nlod-1.0 nlod-2.0 nlpl nokia nosl noweb npl-1.0 npl-1.1 nposl-3.0 nrl
ntia-pd ntp ntp-0 o-uda-1.0 oar occt-pl oclc-2.0 odbl-1.0 odc-by-1.0 offis ofl-1.0
ofl-1.0-no-rfn ofl-1.0-rfn ofl-1.1 ofl-1.1-no-rfn ofl-1.1-rfn ogc-1.0 ogdl-taiwan-1.0
ogl-canada-2.0 ogl-uk-1.0 ogl-uk-2.0 ogl-uk-3.0 ogtsl oldap-1.1 oldap-1.2 oldap-1.3 oldap-1.4
oldap-2.0 oldap-2.0.1 oldap-2.1 oldap-2.2 oldap-2.2.1 oldap-2.2.2 oldap-2.3 oldap-2.4 oldap-2.5
oldap-2.6 oldap-2.7 oldap-2.8 olfl-1.3 oml openmdw-1.0 openpbs-2.3 openssl openssl-standalone
openvision opl-1.0 opl-uk-3.0 opubl-1.0 osc-1.0 oset-pl-2.1 osl-1.0 osl-1.1 osl-2.0 osl-2.1
osl-3.0 ossp padl paratype-free-font-1.3 parity-6.0.0 parity-7.0.0 pddl-1.0 php-3.0 php-3.01
pixar pkgconf plexus pnmstitch polyform-noncommercial-1.0.0 polyform-small-business-1.0.0
postgresql ppl psf-2.0 psfrag psutils python-2.0 python-2.0.1 python-ldap qhull qpl-1.0
qpl-1.0-inria-2004 radvd rdisc rhecos-1.1 rpl-1.1 rpl-1.5 rpsl-1.0 rsa-md rscpl ruby ruby-pty
sax-pd sax-pd-2.0 saxpath scea schemereport sendmail sendmail-8.23 sendmail-open-source-1.1
sgi-b-1.0 sgi-b-1.1 sgi-b-2.0 sgi-opengl sgmlug-pm sgp4 shl-0.5 shl-0.51 simpl-2.0 sissl
sissl-1.2 sl sleepycat smail-gpl smlnj smppl snia snprintf sofa softsurfer soundex spencer-86
spencer-94 spencer-99 spl-1.0 ssh-keyscan ssh-openssh ssh-short ssleay-standalone sspl-1.0
sugarcrm-1.1.3 sul-1.0 sun-ppp sun-ppp-2000 sunpro swl swrule symlinks tapr-ohl-1.0 tcl
tcp-wrappers tekhvc termreadkey tgppl-1.0 thirdeye threeparttable tmate torque-1.1 tosl tpdl
tpl-1.0 trustedqsl ttwl ttyp0 tu-berlin-1.0 tu-berlin-2.0 ubuntu-font-1.0 ucar ucl-1.0 ulem
umich-merit unicode-3.0 unicode-dfs-2015 unicode-dfs-2016 unicode-tou unixcrypt unlicense
unlicense-libtelnet unlicense-libwhirlpool unrar upl-1.0 urt-rle vim vixie-cron vostrom vsl-1.0
w3c w3c-19980720 w3c-20150513 w3m watcom-1.0 widget-workshop wordnet wsuipa wtfnmfpl wtfpl wwl
x11 x11-distribute-modifications-variant x11-no-permit-persons x11-swapped xdebug-1.03 xerox
xfig xfree86-1.1 xinetd xkeyboard-config-zinoviev xlock xnet xpp xskat xzoom ypl-1.0 ypl-1.1 zed
zeeff zend-2.0 zimbra-1.3 zimbra-1.4 zlib zlib-acknowledgement zpl-1.1 zpl-2.0 zpl-2.1
`;
const SPDX_DEPRECATED = `
agpl-1.0 agpl-3.0 bsd-2-clause-freebsd bsd-2-clause-netbsd bzip2-1.0.5 ecos-2.0 gfdl-1.1
gfdl-1.2 gfdl-1.3 gpl-1.0 gpl-1.0+ gpl-2.0 gpl-2.0+ gpl-2.0-with-autoconf-exception
gpl-2.0-with-bison-exception gpl-2.0-with-classpath-exception gpl-2.0-with-font-exception
gpl-2.0-with-gcc-exception gpl-3.0 gpl-3.0+ gpl-3.0-with-autoconf-exception
gpl-3.0-with-gcc-exception lgpl-2.0 lgpl-2.0+ lgpl-2.1 lgpl-2.1+ lgpl-3.0 lgpl-3.0+ net-snmp
nunit standardml-nj wxwindows
`;
const SPDX_EXCEPTIONS = `
389-exception asterisk-exception asterisk-linking-protocols-exception autoconf-exception-2.0
autoconf-exception-3.0 autoconf-exception-generic autoconf-exception-generic-3.0
autoconf-exception-macro bison-exception-1.24 bison-exception-2.2 bootloader-exception
cgal-linking-exception classpath-exception-2.0 classpath-exception-2.0-short clisp-exception-2.0
cryptsetup-openssl-exception digia-qt-lgpl-exception-1.1 digirule-foss-exception
ecos-exception-2.0 erlang-otp-linking-exception fawkes-runtime-exception fltk-exception
fmt-exception font-exception-2.0 freertos-exception-2.0 gcc-exception-2.0 gcc-exception-2.0-note
gcc-exception-3.1 gmsh-exception gnat-exception gnome-examples-exception gnu-compiler-exception
gnu-javamail-exception google-patent-webm gpl-3.0-389-ds-base-exception
gpl-3.0-interface-exception gpl-3.0-linking-exception gpl-3.0-linking-source-exception
gpl-cc-1.0 gstreamer-exception-2005 gstreamer-exception-2008 harbour-exception
i2p-gpl-java-exception independent-modules-exception kicad-libraries-exception
kvirc-openssl-exception lgpl-3.0-linking-exception libpri-openh323-exception libtool-exception
linux-syscall-note llgpl llvm-exception lzma-exception mif-exception mxml-exception
nokia-qt-exception-1.1 ocaml-lgpl-linking-exception occt-exception-1.0
openjdk-assembly-exception-1.0 openvpn-openssl-exception pcre2-exception polyparse-exception
ps-or-pdf-font-exception-20170817 qpl-1.0-inria-2004-exception qt-gpl-exception-1.0
qt-lgpl-exception-1.1 qwt-exception-1.0 romic-exception rrdtool-floss-exception-2.0
rsync-linking-exception sane-exception shl-2.0 shl-2.1 simple-library-usage-exception
spelling-provider-lgpl-exception sqlitestudio-openssl-exception stunnel-exception swi-exception
swift-exception texinfo-exception u-boot-exception-2.0 ubdl-exception
universal-foss-exception-1.0 vsftpd-openssl-exception wxwindows-exception-3.1
x11vnc-openssl-exception
`;
const SPDX_SEE_ALSO = `
0BSD http://landley.net/toybox/license.html https://opensource.org/license/0BSD
3D-Slicer-1.0 https://slicer.org/LICENSE https://github.com/Slicer/Slicer/blob/main/License.txt
AAL https://opensource.org/license/AAL
ADSL https://fedoraproject.org/wiki/Licensing/AmazonDigitalServicesLicense
AFL-1.1 http://opensource.linux-mirror.org/licenses/afl-1.1.txt http://wayback.archive.org/web/20021004124254/http://www.opensource.org/licenses/academic.php
AFL-1.2 http://opensource.linux-mirror.org/licenses/afl-1.2.txt http://wayback.archive.org/web/20021204204652/http://www.opensource.org/licenses/academic.php
AFL-2.0 http://wayback.archive.org/web/20060924134533/http://www.opensource.org/licenses/afl-2.0.txt
AFL-2.1 http://opensource.linux-mirror.org/licenses/afl-2.1.txt https://web.archive.org/web/20061013013632/http://opensource.linux-mirror.org/licenses/afl-2.1.txt https://gitlab.freedesktop.org/dbus/dbus/-/blob/789d97ad53044f94351a958e785c2923643b346a/COPYING#L11-207
AFL-3.0 http://www.rosenlaw.com/AFL3.0.htm https://opensource.org/license/AFL-3.0
AGPL-1.0-only http://www.affero.org/oagpl.html
AGPL-1.0-or-later http://www.affero.org/oagpl.html
AGPL-3.0-only https://www.gnu.org/licenses/agpl.txt https://opensource.org/license/AGPL-3.0-only
AGPL-3.0-or-later https://www.gnu.org/licenses/agpl.txt https://opensource.org/license/AGPL-3.0
AMD-newlib https://sourceware.org/git/?p=newlib-cygwin.git;a=blob;f=newlib/libc/sys/a29khif/_close.S;h=04f52ae00de1dafbd9055ad8d73c5c697a3aae7f;hb=HEAD
AMDPLPA https://fedoraproject.org/wiki/Licensing/AMD_plpa_map_License
AML https://fedoraproject.org/wiki/Licensing/Apple_MIT_License
AML-glslang https://github.com/KhronosGroup/glslang/blob/main/LICENSE.txt#L949 https://docs.omniverse.nvidia.com/install-guide/latest/common/licenses.html
AMPAS https://fedoraproject.org/wiki/Licensing/BSD#AMPASBSD
ANTLR-PD http://www.antlr2.org/license.html
ANTLR-PD-fallback http://www.antlr2.org/license.html
APAFML https://fedoraproject.org/wiki/Licensing/AdobePostscriptAFM
APL-1.0 https://opensource.org/license/APL-1.0
APSL-1.0 https://fedoraproject.org/wiki/Licensing/Apple_Public_Source_License_1.0
APSL-1.1 http://www.opensource.apple.com/source/IOSerialFamily/IOSerialFamily-7/APPLE_LICENSE
APSL-1.2 http://www.samurajdata.se/opensource/mirror/licenses/apsl.php
APSL-2.0 http://www.opensource.apple.com/license/apsl/
ASWF-Digital-Assets-1.0 https://github.com/AcademySoftwareFoundation/foundation/blob/main/digital_assets/aswf_digital_assets_license_v1.0.txt
ASWF-Digital-Assets-1.1 https://github.com/AcademySoftwareFoundation/foundation/blob/main/digital_assets/aswf_digital_assets_license_v1.1.txt
Abstyles https://fedoraproject.org/wiki/Licensing/Abstyles
AdaCore-doc https://github.com/AdaCore/xmlada/blob/master/docs/index.rst https://github.com/AdaCore/gnatcoll-core/blob/master/docs/index.rst https://github.com/AdaCore/gnatcoll-db/blob/master/docs/index.rst
Adobe-2006 https://fedoraproject.org/wiki/Licensing/AdobeLicense
Adobe-Display-PostScript https://gitlab.freedesktop.org/xorg/xserver/-/blob/master/COPYING?ref_type=heads#L752
Adobe-Glyph https://fedoraproject.org/wiki/Licensing/MIT#AdobeGlyph
Adobe-Utopia https://gitlab.freedesktop.org/xorg/font/adobe-utopia-100dpi/-/blob/master/COPYING?ref_type=heads
Advanced-Cryptics-Dictionary https://ftp.gnu.org/gnu/aspell/dict/en/aspell6-en-2020.12.07-0.tar.bz2
Afmparse https://fedoraproject.org/wiki/Licensing/Afmparse
Aladdin http://pages.cs.wisc.edu/~ghost/doc/AFPL/6.01/Public.htm
Apache-1.0 http://www.apache.org/licenses/LICENSE-1.0
Apache-1.1 http://apache.org/licenses/LICENSE-1.1 https://opensource.org/license/apache-1.1
Apache-2.0 https://www.apache.org/licenses/LICENSE-2.0 https://opensource.org/license/apache-2.0
App-s2p https://fedoraproject.org/wiki/Licensing/App-s2p
Arphic-1999 http://ftp.gnu.org/gnu/non-gnu/chinese-fonts-truetype/LICENSE
Artistic-1.0 https://opensource.org/license/Artistic-1.0
Artistic-1.0-Perl http://dev.perl.org/licenses/artistic.html
Artistic-1.0-cl8 https://opensource.org/license/Artistic-1.0
Artistic-2.0 http://www.perlfoundation.org/artistic_license_2_0 https://www.perlfoundation.org/artistic-license-20.html https://opensource.org/license/Artistic-2.0
Artistic-dist https://github.com/pexip/os-perl/blob/833cf4c86cc465ccfc627ff16db67e783156a248/debian/copyright#L2720-L2845
Aspell-RU https://ftp.gnu.org/gnu/aspell/dict/ru/aspell6-ru-0.99f7-1.tar.bz2
BOLA-1.1 https://blitiri.com.ar/p/bola/
BSD-1-Clause https://svnweb.freebsd.org/base/head/include/ifaddrs.h?revision=326823
BSD-2-Clause https://opensource.org/license/BSD-2-Clause
BSD-2-Clause-Darwin https://github.com/file/file/blob/master/COPYING
BSD-2-Clause-Patent https://opensource.org/license/BSD-2-Clause-Patent
BSD-2-Clause-Views http://www.freebsd.org/copyright/freebsd-license.html https://people.freebsd.org/~ivoras/wine/patch-wine-nvidia.sh https://github.com/protegeproject/protege/blob/master/license.txt
BSD-2-Clause-first-lines https://github.com/krb5/krb5/blob/krb5-1.21.2-final/NOTICE#L664-L690 https://web.mit.edu/kerberos/krb5-1.21/doc/mitK5license.html
BSD-2-Clause-pkgconf-disclaimer https://github.com/audacious-media-player/audacious/blob/master/src/audacious/main.cc https://github.com/audacious-media-player/audacious/blob/master/COPYING
BSD-2-Clause-pos-unchanged https://scancode-licensedb.aboutcode.org/bsd-unchanged https://cgit.freebsd.org/src/tree/usr.bin/sockstat/sockstat.c https://github.com/libarchive/libarchive/blob/master/libarchive_fe/line_reader.c https://github.com/freebsd/pkg/blob/main/src/add.c
BSD-3-Clause https://opensource.org/license/BSD-3-Clause https://www.eclipse.org/org/documents/edl-v10.php
BSD-3-Clause-Attribution https://fedoraproject.org/wiki/Licensing/BSD_with_Attribution
BSD-3-Clause-Clear http://labs.metacarta.com/license-explanation.html#license
BSD-3-Clause-HP https://github.com/zdohnal/hplip/blob/master/COPYING#L939
BSD-3-Clause-LBNL https://fedoraproject.org/wiki/Licensing/LBNLBSD
BSD-3-Clause-Modification https://fedoraproject.org/wiki/Licensing:BSD#Modification_Variant
BSD-3-Clause-No-Military-License https://gitlab.syncad.com/hive/dhive/-/blob/master/LICENSE https://github.com/greymass/swift-eosio/blob/master/LICENSE
BSD-3-Clause-No-Nuclear-License http://download.oracle.com/otn-pub/java/licenses/bsd.txt
BSD-3-Clause-No-Nuclear-License-2014 https://java.net/projects/javaeetutorial/pages/BerkeleyLicense
BSD-3-Clause-No-Nuclear-Warranty https://jogamp.org/git/?p=gluegen.git;a=blob_plain;f=LICENSE.txt
BSD-3-Clause-Open-MPI https://www.open-mpi.org/community/license.php http://www.netlib.org/lapack/LICENSE.txt
BSD-3-Clause-OpenWebUI https://github.com/open-webui/open-webui/blob/main/LICENSE
BSD-3-Clause-Sun https://github.com/xmlark/msv/blob/b9316e2f2270bc1606952ea4939ec87fbba157f3/xsdlib/src/main/java/com/sun/msv/datatype/regexp/InternalImpl.java
BSD-3-Clause-Tso https://www.x.org/archive/current/doc/xorg-docs/License.html#Theodore_Tso
BSD-3-Clause-acpica https://github.com/acpica/acpica/blob/master/source/common/acfileio.c#L119
BSD-3-Clause-flex https://github.com/westes/flex/blob/master/COPYING
BSD-4-Clause http://directory.fsf.org/wiki/License:BSD_4Clause https://github.com/jsommers/pytricia/blob/master/patricia.c#L33-L67
BSD-4-Clause-Shortened https://metadata.ftp-master.debian.org/changelogs//main/a/arpwatch/arpwatch_2.1a15-7_copyright
BSD-4-Clause-UC http://www.freebsd.org/copyright/license.html
BSD-4.3RENO https://sourceware.org/git/?p=binutils-gdb.git;a=blob;f=libiberty/strcasecmp.c;h=131d81c2ce7881fa48c363dc5bf5fb302c61ce0b;hb=HEAD https://git.openldap.org/openldap/openldap/-/blob/master/COPYRIGHT#L55-63
BSD-4.3TAHOE https://github.com/389ds/389-ds-base/blob/main/ldap/include/sysexits-compat.h#L15 https://git.savannah.gnu.org/cgit/indent.git/tree/doc/indent.texi?id=a74c6b4ee49397cf330b333da1042bffa60ed14f#n1788
BSD-Advertising-Acknowledgement https://github.com/python-excel/xlrd/blob/master/LICENSE#L33
BSD-Attribution-HPND-disclaimer https://github.com/cyrusimap/cyrus-sasl/blob/master/COPYING
BSD-Inferno-Nettverk https://www.inet.no/dante/LICENSE
BSD-Mark-Modifications https://ftp.gnu.org/gnu/aspell/dict/en/aspell6-en-2020.12.07-0.tar.bz2
BSD-Protection https://fedoraproject.org/wiki/Licensing/BSD_Protection_License
BSD-Source-Code https://github.com/robbiehanson/CocoaHTTPServer/blob/master/LICENSE.txt
BSD-Source-Code-no-disclaimer https://github.com/PicoEFI/PicoEFI/blob/2263ac1a2bc98e5534d64a4896d3cfbbae00745a/LICENSES/LicenseRef-scancode-bsd-no-disclaimer-unmodified.txt
BSD-Source-alt-GPL https://cgit.freebsd.org/src/plain/sys/dev/aic7xxx/aic7xxx_osm.c
BSD-Source-beginning-file https://github.com/lattera/freebsd/blob/master/sys/cam/cam.c#L4
BSD-Systemics https://metacpan.org/release/DPARIS/Crypt-DES-2.07/source/COPYRIGHT
BSD-Systemics-W3Works https://metacpan.org/release/DPARIS/Crypt-Blowfish-2.14/source/COPYRIGHT#L7
BSD-ask-to-endorse https://github.com/sudo-project/sudo/blob/c1307ea9ff340ce0538779f8e456501461fc44b7/plugins/sudoers/redblack.c#L24-L43
BSL-1.0 http://www.boost.org/LICENSE_1_0.txt https://opensource.org/license/BSL-1.0
BUSL-1.1 https://mariadb.com/bsl11/
Baekmuk https://fedoraproject.org/wiki/Licensing:Baekmuk?rd=Licensing/Baekmuk
Bahyph https://fedoraproject.org/wiki/Licensing/Bahyph
Barr https://fedoraproject.org/wiki/Licensing/Barr
Beerware https://fedoraproject.org/wiki/Licensing/Beerware https://people.freebsd.org/~phk/
BitTorrent-1.0 http://sources.gentoo.org/cgi-bin/viewvc.cgi/gentoo-x86/licenses/BitTorrent?r1=1.1&r2=1.1.1.1&diff_format=s
BitTorrent-1.1 http://directory.fsf.org/wiki/License:BitTorrentOSL1.1
Bitstream-Charter https://fedoraproject.org/wiki/Licensing/Charter#License_Text https://raw.githubusercontent.com/blackhole89/notekit/master/data/fonts/Charter%20license.txt
Bitstream-Vera https://web.archive.org/web/20080207013128/http://www.gnome.org/fonts/ https://docubrain.com/sites/default/files/licenses/bitstream-vera.html
BlueOak-1.0.0 https://blueoakcouncil.org/license/1.0.0
Boehm-GC https://fedoraproject.org/wiki/Licensing:MIT#Another_Minimal_variant_(found_in_libatomic_ops) https://github.com/uim/libgcroots/blob/master/COPYING https://github.com/ivmai/libatomic_ops/blob/master/LICENSE
Boehm-GC-without-fee https://github.com/MariaDB/server/blob/11.6/libmysqld/lib_sql.cc
Borceux https://fedoraproject.org/wiki/Licensing/Borceux
Brian-Gladman-2-Clause https://github.com/krb5/krb5/blob/krb5-1.21.2-final/NOTICE#L140-L156 https://web.mit.edu/kerberos/krb5-1.21/doc/mitK5license.html
Brian-Gladman-3-Clause https://github.com/SWI-Prolog/packages-clib/blob/master/sha1/brg_endian.h
Brian-Gladman-3-Clause-no-conversion https://github.com/krb5/krb5/blob/kfw-4.0.1-beta1/src/lib/crypto/builtin/aes/aesopt.h
Buddy https://sourceforge.net/p/buddy/gitcode/ci/master/tree/README
Bugroff https://tunes.org/legalese/bugroff.html
C-UDA-1.0 https://github.com/microsoft/Computational-Use-of-Data-Agreement/blob/master/C-UDA-1.0.md https://cdla.dev/computational-use-of-data-agreement-v1-0/
CAL-1.0 http://cryptographicautonomylicense.com/license-text.html https://opensource.org/license/CAL-1.0
CAL-1.0-Combined-Work-Exception http://cryptographicautonomylicense.com/license-text.html https://opensource.org/license/CAL-1.0
CAPEC-tou https://capec.mitre.org/about/termsofuse.html
CATOSL-1.1 https://opensource.org/license/CATOSL-1.1
CC-BY-1.0 https://creativecommons.org/licenses/by/1.0/legalcode
CC-BY-2.0 https://creativecommons.org/licenses/by/2.0/legalcode
CC-BY-2.5 https://creativecommons.org/licenses/by/2.5/legalcode
CC-BY-2.5-AU https://creativecommons.org/licenses/by/2.5/au/legalcode
CC-BY-3.0 https://creativecommons.org/licenses/by/3.0/legalcode
CC-BY-3.0-AT https://creativecommons.org/licenses/by/3.0/at/legalcode
CC-BY-3.0-AU https://creativecommons.org/licenses/by/3.0/au/legalcode
CC-BY-3.0-DE https://creativecommons.org/licenses/by/3.0/de/legalcode
CC-BY-3.0-IGO https://creativecommons.org/licenses/by/3.0/igo/legalcode
CC-BY-3.0-NL https://creativecommons.org/licenses/by/3.0/nl/legalcode
CC-BY-3.0-US https://creativecommons.org/licenses/by/3.0/us/legalcode
CC-BY-4.0 https://creativecommons.org/licenses/by/4.0/legalcode
CC-BY-NC-1.0 https://creativecommons.org/licenses/by-nc/1.0/legalcode
CC-BY-NC-2.0 https://creativecommons.org/licenses/by-nc/2.0/legalcode
CC-BY-NC-2.5 https://creativecommons.org/licenses/by-nc/2.5/legalcode
CC-BY-NC-3.0 https://creativecommons.org/licenses/by-nc/3.0/legalcode
CC-BY-NC-3.0-DE https://creativecommons.org/licenses/by-nc/3.0/de/legalcode
CC-BY-NC-3.0-IGO https://creativecommons.org/licenses/by-nc/3.0/igo/legalcode
CC-BY-NC-4.0 https://creativecommons.org/licenses/by-nc/4.0/legalcode
CC-BY-NC-ND-1.0 https://creativecommons.org/licenses/by-nd-nc/1.0/legalcode
CC-BY-NC-ND-2.0 https://creativecommons.org/licenses/by-nc-nd/2.0/legalcode
CC-BY-NC-ND-2.5 https://creativecommons.org/licenses/by-nc-nd/2.5/legalcode
CC-BY-NC-ND-3.0 https://creativecommons.org/licenses/by-nc-nd/3.0/legalcode
CC-BY-NC-ND-3.0-DE https://creativecommons.org/licenses/by-nc-nd/3.0/de/legalcode
CC-BY-NC-ND-3.0-IGO https://creativecommons.org/licenses/by-nc-nd/3.0/igo/legalcode
CC-BY-NC-ND-4.0 https://creativecommons.org/licenses/by-nc-nd/4.0/legalcode
CC-BY-NC-SA-1.0 https://creativecommons.org/licenses/by-nc-sa/1.0/legalcode
CC-BY-NC-SA-2.0 https://creativecommons.org/licenses/by-nc-sa/2.0/legalcode
CC-BY-NC-SA-2.0-DE https://creativecommons.org/licenses/by-nc-sa/2.0/de/legalcode
CC-BY-NC-SA-2.0-FR https://creativecommons.org/licenses/by-nc-sa/2.0/fr/legalcode
CC-BY-NC-SA-2.0-UK https://creativecommons.org/licenses/by-nc-sa/2.0/uk/legalcode
CC-BY-NC-SA-2.5 https://creativecommons.org/licenses/by-nc-sa/2.5/legalcode
CC-BY-NC-SA-3.0 https://creativecommons.org/licenses/by-nc-sa/3.0/legalcode
CC-BY-NC-SA-3.0-DE https://creativecommons.org/licenses/by-nc-sa/3.0/de/legalcode
CC-BY-NC-SA-3.0-IGO https://creativecommons.org/licenses/by-nc-sa/3.0/igo/legalcode
CC-BY-NC-SA-4.0 https://creativecommons.org/licenses/by-nc-sa/4.0/legalcode
CC-BY-ND-1.0 https://creativecommons.org/licenses/by-nd/1.0/legalcode
CC-BY-ND-2.0 https://creativecommons.org/licenses/by-nd/2.0/legalcode
CC-BY-ND-2.5 https://creativecommons.org/licenses/by-nd/2.5/legalcode
CC-BY-ND-3.0 https://creativecommons.org/licenses/by-nd/3.0/legalcode
CC-BY-ND-3.0-DE https://creativecommons.org/licenses/by-nd/3.0/de/legalcode
CC-BY-ND-4.0 https://creativecommons.org/licenses/by-nd/4.0/legalcode
CC-BY-SA-1.0 https://creativecommons.org/licenses/by-sa/1.0/legalcode
CC-BY-SA-2.0 https://creativecommons.org/licenses/by-sa/2.0/legalcode
CC-BY-SA-2.0-UK https://creativecommons.org/licenses/by-sa/2.0/uk/legalcode
CC-BY-SA-2.1-JP https://creativecommons.org/licenses/by-sa/2.1/jp/legalcode
CC-BY-SA-2.5 https://creativecommons.org/licenses/by-sa/2.5/legalcode
CC-BY-SA-3.0 https://creativecommons.org/licenses/by-sa/3.0/legalcode
CC-BY-SA-3.0-AT https://creativecommons.org/licenses/by-sa/3.0/at/legalcode
CC-BY-SA-3.0-DE https://creativecommons.org/licenses/by-sa/3.0/de/legalcode
CC-BY-SA-3.0-IGO https://creativecommons.org/licenses/by-sa/3.0/igo/legalcode
CC-BY-SA-4.0 https://creativecommons.org/licenses/by-sa/4.0/legalcode
CC-PDDC https://creativecommons.org/licenses/publicdomain/
CC-PDM-1.0 https://creativecommons.org/publicdomain/mark/1.0/ https://creativecommons.org/share-your-work/cclicenses/
CC-SA-1.0 https://creativecommons.org/licenses/sa/1.0/legalcode
CC0-1.0 https://creativecommons.org/publicdomain/zero/1.0/legalcode
CDDL-1.0 https://opensource.org/license/CDDL-1.0
CDDL-1.1 http://glassfish.java.net/public/CDDL+GPL_1_1.html https://javaee.github.io/glassfish/LICENSE
CDL-1.0 http://www.opensource.apple.com/cdl/ https://fedoraproject.org/wiki/Licensing/Common_Documentation_License https://www.gnu.org/licenses/license-list.html#ACDL
CDLA-Permissive-1.0 https://cdla.io/permissive-1-0
CDLA-Permissive-2.0 https://cdla.dev/permissive-2-0
CDLA-Sharing-1.0 https://cdla.io/sharing-1-0
CECILL-1.0 http://www.cecill.info/licences/Licence_CeCILL_V1-fr.html
CECILL-1.1 http://www.cecill.info/licences/Licence_CeCILL_V1.1-US.html
CECILL-2.0 http://www.cecill.info/licences/Licence_CeCILL_V2-en.html
CECILL-2.1 http://www.cecill.info/licences/Licence_CeCILL_V2.1-en.html
CECILL-B http://www.cecill.info/licences/Licence_CeCILL-B_V1-en.html
CECILL-C http://www.cecill.info/licences/Licence_CeCILL-C_V1-en.html
CERN-OHL-1.1 https://www.ohwr.org/project/licenses/wikis/cern-ohl-v1.1
CERN-OHL-1.2 https://www.ohwr.org/project/licenses/wikis/cern-ohl-v1.2
CERN-OHL-P-2.0 https://www.ohwr.org/project/cernohl/wikis/Documents/CERN-OHL-version-2
CERN-OHL-S-2.0 https://www.ohwr.org/project/cernohl/wikis/Documents/CERN-OHL-version-2
CERN-OHL-W-2.0 https://www.ohwr.org/project/cernohl/wikis/Documents/CERN-OHL-version-2
CFITSIO https://heasarc.gsfc.nasa.gov/docs/software/fitsio/c/f_user/node9.html https://heasarc.gsfc.nasa.gov/docs/software/ftools/fv/doc/license.html
CMU-Mach https://www.cs.cmu.edu/~410/licenses.html
CMU-Mach-nodoc https://github.com/krb5/krb5/blob/krb5-1.21.2-final/NOTICE#L718-L728 https://web.mit.edu/kerberos/krb5-1.21/doc/mitK5license.html
CNRI-Jython http://www.jython.org/license.html
CNRI-Python https://opensource.org/license/CNRI-Python
CNRI-Python-GPL-Compatible http://www.python.org/download/releases/1.6.1/download_win/ https://opensource.org/license/CNRI-Python-GPL-Compatible
COIL-1.0 https://coil.apotheon.org/plaintext/01.0.txt
CPAL-1.0 https://opensource.org/license/CPAL-1.0
CPL-1.0 https://opensource.org/license/CPL-1.0
CPOL-1.02 http://www.codeproject.com/info/cpol10.aspx
CUA-OPL-1.0 https://opensource.org/license/CUA-OPL-1.0
Caldera http://www.lemis.com/grog/UNIX/ancient-source-all.pdf
Caldera-no-preamble https://github.com/apache/apr/blob/trunk/LICENSE#L298C6-L298C29
Catharon https://github.com/scummvm/scummvm/blob/v2.8.0/LICENSES/CatharonLicense.txt
ClArtistic http://gianluca.dellavedova.org/2011/01/03/clarified-artistic-license/ http://www.ncftp.com/ncftp/doc/LICENSE.txt
Clips https://github.com/DrItanium/maya/blob/master/LICENSE.CLIPS
Community-Spec-1.0 https://github.com/CommunitySpecification/1.0/blob/master/1._Community_Specification_License-v1.md
Condor-1.1 http://research.cs.wisc.edu/condor/license.html#condor http://web.archive.org/web/20111123062036/http://research.cs.wisc.edu/condor/license.html#condor
Cornell-Lossless-JPEG https://android.googlesource.com/platform/external/dng_sdk/+/refs/heads/master/source/dng_lossless_jpeg.cpp#16 https://www.mssl.ucl.ac.uk/~mcrw/src/20050920/proto.h https://gitlab.freedesktop.org/libopenraw/libopenraw/blob/master/lib/ljpegdecompressor.cpp#L32
Cronyx https://gitlab.freedesktop.org/xorg/font/alias/-/blob/master/COPYING https://gitlab.freedesktop.org/xorg/font/cronyx-cyrillic/-/blob/master/COPYING https://gitlab.freedesktop.org/xorg/font/misc-cyrillic/-/blob/master/COPYING https://gitlab.freedesktop.org/xorg/font/screen-cyrillic/-/blob/master/COPYING
Crossword https://fedoraproject.org/wiki/Licensing/Crossword
CryptoSwift https://github.com/krzyzanowskim/CryptoSwift/blob/main/LICENSE
CrystalStacker https://fedoraproject.org/wiki/Licensing:CrystalStacker?rd=Licensing/CrystalStacker
Cube https://fedoraproject.org/wiki/Licensing/Cube
D-FSL-1.0 http://www.dipp.nrw.de/d-fsl/lizenzen/ http://www.dipp.nrw.de/d-fsl/index_html/lizenzen/de/D-FSL-1_0_de.txt http://www.dipp.nrw.de/d-fsl/index_html/lizenzen/en/D-FSL-1_0_en.txt https://www.hbz-nrw.de/produkte/open-access/lizenzen/dfsl https://www.hbz-nrw.de/produkte/open-access/lizenzen/dfsl/deutsche-freie-software-lizenz https://www.hbz-nrw.de/produkte/open-access/lizenzen/dfsl/german-free-software-license https://www.hbz-nrw.de/produkte/open-access/lizenzen/dfsl/D-FSL-1_0_de.txt/at_download/file https://www.hbz-nrw.de/produkte/open-access/lizenzen/dfsl/D-FSL-1_0_en.txt/at_download/file
DEC-3-Clause https://gitlab.freedesktop.org/xorg/xserver/-/blob/master/COPYING?ref_type=heads#L239
DL-DE-BY-2.0 https://www.govdata.de/dl-de/by-2-0
DL-DE-ZERO-2.0 https://www.govdata.de/dl-de/zero-2-0
DOC http://www.cs.wustl.edu/~schmidt/ACE-copying.html https://www.dre.vanderbilt.edu/~schmidt/ACE-copying.html
DRL-1.0 https://github.com/Neo23x0/sigma/blob/master/LICENSE.Detection.Rules.md
DRL-1.1 https://github.com/SigmaHQ/Detection-Rule-License/blob/6ec7fbde6101d101b5b5d1fcb8f9b69fbc76c04a/LICENSE.Detection.Rules.md
DSDP https://fedoraproject.org/wiki/Licensing/DSDP
DocBook-DTD http://www.docbook.org/xml/simple/1.1/docbook-simple-1.1.zip
DocBook-Schema https://github.com/docbook/xslt10-stylesheets/blob/efd62655c11cc8773708df7a843613fa1e932bf8/xsl/assembly/schema/docbook51b7.rnc
DocBook-Stylesheet http://www.docbook.org/xml/5.0/docbook-5.0.zip
DocBook-XML https://github.com/docbook/xslt10-stylesheets/blob/efd62655c11cc8773708df7a843613fa1e932bf8/xsl/COPYING#L27
Dotseqn https://fedoraproject.org/wiki/Licensing/Dotseqn
ECL-1.0 https://opensource.org/license/ECL-1.0
ECL-2.0 https://opensource.org/license/ECL-2.0
EFL-1.0 http://www.eiffel-nice.org/license/forum.txt https://opensource.org/license/EFL-1.0
EFL-2.0 http://www.eiffel-nice.org/license/eiffel-forum-license-2.html https://opensource.org/license/EFL-2.0
EPICS https://epics.anl.gov/license/open.php
EPL-1.0 http://www.eclipse.org/legal/epl-v10.html https://opensource.org/license/EPL-1.0
EPL-2.0 https://www.eclipse.org/legal/epl-2.0 https://www.opensource.org/license/EPL-2.0 https://www.eclipse.org/legal/epl-v20.html https://projects.eclipse.org/license/epl-2.0
ESA-PL-permissive-2.4 https://essr.esa.int/license/european-space-agency-public-license-v2-4-permissive-type-3
ESA-PL-strong-copyleft-2.4 https://essr.esa.int/license/european-space-agency-public-license-v2-4-strong-copyleft-type-1
ESA-PL-weak-copyleft-2.4 https://essr.esa.int/license/european-space-agency-public-license-v2-4-weak-copyleft-type-2
EUDatagrid http://eu-datagrid.web.cern.ch/eu-datagrid/license.html https://opensource.org/license/EUDatagrid
EUPL-1.0 http://ec.europa.eu/idabc/en/document/7330.html http://ec.europa.eu/idabc/servlets/Doc027f.pdf?id=31096
EUPL-1.1 https://joinup.ec.europa.eu/software/page/eupl/licence-eupl https://joinup.ec.europa.eu/sites/default/files/custom-page/attachment/eupl1.1.-licence-en_0.pdf https://opensource.org/license/EUPL-1.1
EUPL-1.2 https://joinup.ec.europa.eu/page/eupl-text-11-12 https://joinup.ec.europa.eu/sites/default/files/custom-page/attachment/eupl_v1.2_en.pdf https://joinup.ec.europa.eu/sites/default/files/custom-page/attachment/2020-03/EUPL-1.2%20EN.txt https://joinup.ec.europa.eu/sites/default/files/inline-files/EUPL%20v1_2%20EN(1).txt http://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32017D0863 https://opensource.org/license/EUPL-1.2 https://interoperable-europe.ec.europa.eu/sites/default/files/inline-files/EUPL%20v1_2%20EN(1).txt
Elastic-2.0 https://www.elastic.co/licensing/elastic-license https://github.com/elastic/elasticsearch/blob/master/licenses/ELASTIC-LICENSE-2.0.txt
Entessa https://opensource.org/license/Entessa
ErlPL-1.1 http://www.erlang.org/EPLICENSE
Eurosym https://fedoraproject.org/wiki/Licensing/Eurosym
FBM https://github.com/SWI-Prolog/packages-xpce/blob/161a40cd82004f731ba48024f9d30af388a7edf5/src/img/gifwrite.c#L21-L26
FDK-AAC https://fedoraproject.org/wiki/Licensing/FDK-AAC https://directory.fsf.org/wiki/License:Fdk
FDK-MPEG-H https://github.com/Fraunhofer-IIS/mpeghdec/blob/main/LICENSE.txt
FSFAP https://www.gnu.org/prep/maintain/html_node/License-Notices-for-Other-Files.html
FSFAP-no-warranty-disclaimer https://git.savannah.gnu.org/cgit/wget.git/tree/util/trunc.c?h=v1.21.3&id=40747a11e44ced5a8ac628a41f879ced3e2ebce9#n6
FSFUL https://fedoraproject.org/wiki/Licensing/FSF_Unlimited_License
FSFULLR https://fedoraproject.org/wiki/Licensing/FSF_Unlimited_License#License_Retention_Variant
FSFULLRSD https://git.savannah.gnu.org/cgit/gnulib.git/tree/modules/COPYING?id=7b08932179d0d6b017f7df01a2ddf6e096b038e3
FSFULLRWD https://lists.gnu.org/archive/html/autoconf/2012-04/msg00061.html
FSL-1.1-ALv2 https://fsl.software/FSL-1.1-ALv2.template.md
FSL-1.1-MIT https://fsl.software/FSL-1.1-MIT.template.md
FTL http://freetype.fis.uniroma2.it/FTL.TXT http://git.savannah.gnu.org/cgit/freetype/freetype2.git/tree/docs/FTL.TXT http://gitlab.freedesktop.org/freetype/freetype/-/raw/master/docs/FTL.TXT
Fair https://web.archive.org/web/20150926120323/http://fairlicense.org/ https://opensource.org/license/Fair
Ferguson-Twofish https://github.com/wernerd/ZRTPCPP/blob/6b3cd8e6783642292bad0c21e3e5e5ce45ff3e03/cryptcommon/twofish.c#L113C3-L127
Frameworx-1.0 https://opensource.org/license/Frameworx-1.0
FreeBSD-DOC https://www.freebsd.org/copyright/freebsd-doc-license/
FreeImage http://freeimage.sourceforge.net/freeimage-license.txt
Furuseth https://git.openldap.org/openldap/openldap/-/blob/master/COPYRIGHT?ref_type=heads#L39-51
GCR-docs https://github.com/GNOME/gcr/blob/master/docs/COPYING
GD https://libgd.github.io/manuals/2.3.0/files/license-txt.html
GFDL-1.1-invariants-only https://www.gnu.org/licenses/old-licenses/fdl-1.1.txt
GFDL-1.1-invariants-or-later https://www.gnu.org/licenses/old-licenses/fdl-1.1.txt
GFDL-1.1-no-invariants-only https://www.gnu.org/licenses/old-licenses/fdl-1.1.txt
GFDL-1.1-no-invariants-or-later https://www.gnu.org/licenses/old-licenses/fdl-1.1.txt
GFDL-1.1-only https://www.gnu.org/licenses/old-licenses/fdl-1.1.txt
GFDL-1.1-or-later https://www.gnu.org/licenses/old-licenses/fdl-1.1.txt
GFDL-1.2-invariants-only https://www.gnu.org/licenses/old-licenses/fdl-1.2.txt
GFDL-1.2-invariants-or-later https://www.gnu.org/licenses/old-licenses/fdl-1.2.txt
GFDL-1.2-no-invariants-only https://www.gnu.org/licenses/old-licenses/fdl-1.2.txt
GFDL-1.2-no-invariants-or-later https://www.gnu.org/licenses/old-licenses/fdl-1.2.txt
GFDL-1.2-only https://www.gnu.org/licenses/old-licenses/fdl-1.2.txt
GFDL-1.2-or-later https://www.gnu.org/licenses/old-licenses/fdl-1.2.txt
GFDL-1.3-invariants-only https://www.gnu.org/licenses/fdl-1.3.txt
GFDL-1.3-invariants-or-later https://www.gnu.org/licenses/fdl-1.3.txt
GFDL-1.3-no-invariants-only https://www.gnu.org/licenses/fdl-1.3.txt
GFDL-1.3-no-invariants-or-later https://www.gnu.org/licenses/fdl-1.3.txt
GFDL-1.3-only https://www.gnu.org/licenses/fdl-1.3.txt
GFDL-1.3-or-later https://www.gnu.org/licenses/fdl-1.3.txt
GL2PS http://www.geuz.org/gl2ps/COPYING.GL2PS
GLWTPL https://github.com/me-shaon/GLWTPL/commit/da5f6bc734095efbacb442c0b31e33a65b9d6e85
GPL-1.0-only https://www.gnu.org/licenses/old-licenses/gpl-1.0-standalone.html
GPL-1.0-or-later https://www.gnu.org/licenses/old-licenses/gpl-1.0-standalone.html
GPL-2.0-only https://www.gnu.org/licenses/old-licenses/gpl-2.0-standalone.html https://www.gnu.org/licenses/old-licenses/gpl-2.0.txt https://opensource.org/license/GPL-2.0-only https://github.com/openjdk/jdk/blob/6162e2c5213c5dd7c1127fd9616b543efa898962/LICENSE
GPL-2.0-or-later https://www.gnu.org/licenses/old-licenses/gpl-2.0-standalone.html https://opensource.org/license/GPL-2.0 https://github.com/openjdk/jdk/blob/6162e2c5213c5dd7c1127fd9616b543efa898962/LICENSE
GPL-3.0-only https://www.gnu.org/licenses/gpl-3.0-standalone.html https://opensource.org/license/GPL-3.0-only
GPL-3.0-or-later https://www.gnu.org/licenses/gpl-3.0-standalone.html https://opensource.org/license/GPL-3.0
Game-Programming-Gems https://github.com/OGRECave/ogre/blob/master/OgreMain/include/OgreSingleton.h#L28C3-L35C46
Giftware http://liballeg.org/license.html#allegro-4-the-giftware-license
Glide http://www.users.on.net/~triforce/glidexp/COPYING.txt
Glulxe https://fedoraproject.org/wiki/Licensing/Glulxe
Graphics-Gems https://github.com/erich666/GraphicsGems/blob/master/LICENSE.md
Gutmann https://www.cs.auckland.ac.nz/~pgut001/dumpasn1.c
HDF5 https://github.com/HDFGroup/hdf5/?tab=License-1-ov-file#readme
HIDAPI https://github.com/signal11/hidapi/blob/master/LICENSE-orig.txt
HP-1986 https://sourceware.org/git/?p=newlib-cygwin.git;a=blob;f=newlib/libc/machine/hppa/memchr.S;h=1cca3e5e8867aa4bffef1f75a5c1bba25c0c441e;hb=HEAD#l2
HP-1989 https://github.com/bleargh45/Data-UUID/blob/master/LICENSE
HPND https://opensource.org/license/HPND http://lists.opensource.org/pipermail/license-discuss_lists.opensource.org/2002-November/006304.html
HPND-DEC https://gitlab.freedesktop.org/xorg/app/xkbcomp/-/blob/master/COPYING?ref_type=heads#L69
HPND-Fenneberg-Livingston https://github.com/FreeRADIUS/freeradius-client/blob/master/COPYRIGHT#L32 https://github.com/radcli/radcli/blob/master/COPYRIGHT#L34
HPND-INRIA-IMAG https://github.com/ppp-project/ppp/blob/master/pppd/ipv6cp.c#L75-L83
HPND-Intel https://sourceware.org/git/?p=newlib-cygwin.git;a=blob;f=newlib/libc/machine/i960/memcpy.S;hb=HEAD
HPND-Kevlin-Henney https://github.com/mruby/mruby/blob/83d12f8d52522cdb7c8cc46fad34821359f453e6/mrbgems/mruby-dir/src/Win/dirent.c#L127-L140
HPND-MIT-disclaimer https://metacpan.org/release/NLNETLABS/Net-DNS-SEC-1.22/source/LICENSE
HPND-Markus-Kuhn https://www.cl.cam.ac.uk/~mgk25/ucs/wcwidth.c https://sourceware.org/git/?p=binutils-gdb.git;a=blob;f=readline/readline/support/wcwidth.c;h=0f5ec995796f4813abbcf4972aec0378ab74722a;hb=HEAD#l55
HPND-Pbmplus https://sourceforge.net/p/netpbm/code/HEAD/tree/super_stable/netpbm.c#l8
HPND-SMC https://docs.python.org/3/license.html#execution-tracing
HPND-UC https://core.tcl-lang.org/tk/file?name=compat/unistd.h
HPND-UC-export-US https://github.com/RTimothyEdwards/magic/blob/master/LICENSE
HPND-doc https://gitlab.freedesktop.org/xorg/lib/libxext/-/blob/master/COPYING?ref_type=heads#L185-197 https://gitlab.freedesktop.org/xorg/lib/libxtst/-/blob/master/COPYING?ref_type=heads#L70-77
HPND-doc-sell https://gitlab.freedesktop.org/xorg/lib/libxtst/-/blob/master/COPYING?ref_type=heads#L108-117 https://gitlab.freedesktop.org/xorg/lib/libxext/-/blob/master/COPYING?ref_type=heads#L153-162
HPND-export-US https://www.kermitproject.org/ck90.html#source
HPND-export-US-acknowledgement https://github.com/krb5/krb5/blob/krb5-1.21.2-final/NOTICE#L831-L852 https://web.mit.edu/kerberos/krb5-1.21/doc/mitK5license.html
HPND-export-US-modify https://github.com/krb5/krb5/blob/krb5-1.21.2-final/NOTICE#L1157-L1182 https://github.com/pythongssapi/k5test/blob/v0.10.3/K5TEST-LICENSE.txt
HPND-export2-US https://github.com/krb5/krb5/blob/krb5-1.21.2-final/NOTICE#L111-L133 https://web.mit.edu/kerberos/krb5-1.21/doc/mitK5license.html
HPND-merchantability-variant https://sourceware.org/git/?p=newlib-cygwin.git;a=blob;f=newlib/libc/misc/fini.c;hb=HEAD
HPND-sell-MIT-disclaimer-xserver https://gitlab.freedesktop.org/xorg/xserver/-/blob/master/COPYING?ref_type=heads#L1781
HPND-sell-regexpr https://gitlab.com/bacula-org/bacula/-/blob/Branch-11.0/bacula/LICENSE-FOSS?ref_type=heads#L245
HPND-sell-variant https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/sunrpc/auth_gss/gss_generic_token.c?h=v4.19 https://github.com/kfish/xsel/blob/master/COPYING
HPND-sell-variant-MIT-disclaimer https://github.com/sigmavirus24/x11-ssh-askpass/blob/master/README
HPND-sell-variant-MIT-disclaimer-rev https://github.com/sigmavirus24/x11-ssh-askpass/blob/master/dynlist.c
HPND-sell-variant-critical-systems https://gitlab.freedesktop.org/xorg/driver/xf86-video-voodoo/-/blob/68a5b6d98ae34749cca889f4373b4043d00bfe6a/src/voodoo_dga.c#L12-33
HTMLTIDY https://github.com/htacg/tidy-html5/blob/next/README/LICENSE.md
HaskellReport https://fedoraproject.org/wiki/Licensing/Haskell_Language_Report_License
Hippocratic-2.1 https://firstdonoharm.dev/version/2/1/license.html https://github.com/EthicalSource/hippocratic-license/blob/58c0e646d64ff6fbee275bfe2b9492f914e3ab2a/LICENSE.txt
Hippocratic-3.0-core https://firstdonoharm.dev/version/3/0/core.txt
IBM-pibs http://git.denx.de/?p=u-boot.git;a=blob;f=arch/powerpc/cpu/ppc4xx/miiphy.c;h=297155fdafa064b955e53e9832de93bfb0cfb85b;hb=9fab4bf4cc077c21e43941866f3f2c196f28670d
ICU http://source.icu-project.org/repos/icu/icu/trunk/license.html
IEC-Code-Components-EULA https://www.iec.ch/webstore/custserv/pdf/CC-EULA.pdf https://www.iec.ch/CCv1 https://www.iec.ch/copyright
IJG http://dev.w3.org/cvsweb/Amaya/libjpeg/Attic/README?rev=1.2 https://github.com/vstroebel/jpeg-encoder/blob/main/src/fdct.rs#L1-L72 https://github.com/libjpeg-turbo/libjpeg-turbo/blob/main/README.ijg#L117-L161
IJG-short https://sourceforge.net/p/xmedcon/code/ci/master/tree/libs/ljpg/
IPA https://opensource.org/license/IPA
IPL-1.0 https://opensource.org/license/IPL-1.0
ISC https://www.isc.org/licenses/ https://www.isc.org/downloads/software-support-policy/isc-license/ https://opensource.org/license/ISC
ISC-Veillard https://raw.githubusercontent.com/GNOME/libxml2/4c2e7c651f6c2f0d1a74f350cbda95f7df3e7017/hash.c https://github.com/GNOME/libxml2/blob/master/dict.c https://sourceforge.net/p/ctrio/git/ci/master/tree/README
ISO-permission https://gitlab.com/agmartin/linuxdoc-tools/-/blob/master/iso-entities/COPYING?ref_type=heads https://www.itu.int/ITU-T/formal-language/itu-t/t/t173/1997/ISOMHEG-sir.html
ImageMagick http://www.imagemagick.org/script/license.php
Imlib2 http://trac.enlightenment.org/e/browser/trunk/imlib2/COPYING https://git.enlightenment.org/legacy/imlib2.git/tree/COPYING
Info-ZIP http://www.info-zip.org/license.html
Informatica https://raw.githubusercontent.com/landtuna/open-mtools/6c04c2882eca7c4313ec267766ea53ac9bfe129b/msend.c https://raw.githubusercontent.com/landtuna/open-mtools/6c04c2882eca7c4313ec267766ea53ac9bfe129b/mdump.c
Inner-Net-2.0 https://fedoraproject.org/wiki/Licensing/Inner_Net_License https://sourceware.org/git/?p=glibc.git;a=blob;f=LICENSES;h=530893b1dc9ea00755603c68fb36bd4fc38a7be8;hb=HEAD#l207
InnoSetup https://github.com/jrsoftware/issrc/blob/HEAD/license.txt
Intel https://opensource.org/license/Intel
Intel-ACPI https://fedoraproject.org/wiki/Licensing/Intel_ACPI_Software_License_Agreement
Interbase-1.0 https://web.archive.org/web/20060319014854/http://info.borland.com/devsupport/interbase/opensource/IPL.html
JPL-image https://www.jpl.nasa.gov/jpl-image-use-policy
JPNIC https://gitlab.isc.org/isc-projects/bind9/blob/master/COPYRIGHT#L366
JSON http://www.json.org/license.html
Jam https://www.boost.org/doc/libs/1_35_0/doc/html/jam.html https://web.archive.org/web/20160330173339/https://swarm.workshop.perforce.com/files/guest/perforce_software/jam/src/README
JasPer-2.0 http://www.ece.uvic.ca/~mdadams/jasper/LICENSE
Kastrup https://ctan.math.utah.edu/ctan/tex-archive/macros/generic/kastrup/binhex.dtx
Kazlib http://git.savannah.gnu.org/cgit/kazlib.git/tree/except.c?id=0062df360c2d17d57f6af19b0e444c51feb99036
Knuth-CTAN https://ctan.org/license/knuth
LAL-1.2 http://artlibre.org/licence/lal/licence-art-libre-12/
LAL-1.3 https://artlibre.org/
LGPL-2.0-only https://www.gnu.org/licenses/old-licenses/lgpl-2.0-standalone.html
LGPL-2.0-or-later https://www.gnu.org/licenses/old-licenses/lgpl-2.0-standalone.html
LGPL-2.1-only https://www.gnu.org/licenses/old-licenses/lgpl-2.1-standalone.html https://www.gnu.org/licenses/old-licenses/lgpl-2.1.html https://opensource.org/license/LGPL-2.1-only
LGPL-2.1-or-later https://www.gnu.org/licenses/old-licenses/lgpl-2.1-standalone.html https://www.gnu.org/licenses/old-licenses/lgpl-2.1.html https://opensource.org/license/LGPL-2.1
LGPL-3.0-only https://www.gnu.org/licenses/lgpl-3.0-standalone.html https://www.gnu.org/licenses/lgpl+gpl-3.0.txt https://opensource.org/license/LGPL-3.0
LGPL-3.0-or-later https://www.gnu.org/licenses/lgpl-3.0-standalone.html https://www.gnu.org/licenses/lgpl+gpl-3.0.txt https://opensource.org/license/LGPL-3.0
LGPLLR http://www-igm.univ-mlv.fr/~unitex/lgpllr.html
LOOP https://gitlab.com/embeddable-common-lisp/ecl/-/blob/develop/src/lsp/loop.lsp http://git.savannah.gnu.org/cgit/gcl.git/tree/gcl/lsp/gcl_loop.lsp?h=Version_2_6_13pre https://sourceforge.net/p/sbcl/sbcl/ci/master/tree/src/code/loop.lisp https://github.com/cl-adams/adams/blob/master/LICENSE.md https://github.com/blakemcbride/eclipse-lisp/blob/master/lisp/loop.lisp https://gitlab.common-lisp.net/cmucl/cmucl/-/blob/master/src/code/loop.lisp
LPD-document https://github.com/Cyan4973/xxHash/blob/dev/doc/xxhash_spec.md https://www.ietf.org/rfc/rfc1952.txt
LPL-1.0 https://opensource.org/license/LPL-1.0
LPL-1.02 http://plan9.bell-labs.com/plan9/license.html https://opensource.org/license/LPL-1.02
LPPL-1.0 http://www.latex-project.org/lppl/lppl-1-0.txt
LPPL-1.1 http://www.latex-project.org/lppl/lppl-1-1.txt
LPPL-1.2 http://www.latex-project.org/lppl/lppl-1-2.txt
LPPL-1.3a http://www.latex-project.org/lppl/lppl-1-3a.txt
LPPL-1.3c http://www.latex-project.org/lppl/LPPL-1.3c.txt https://opensource.org/license/LPPL-1.3c
LZMA-SDK-9.11-to-9.20 https://www.7-zip.org/sdk.html https://sourceforge.net/projects/sevenzip/files/LZMA%20SDK/
LZMA-SDK-9.22 https://www.7-zip.org/sdk.html https://sourceforge.net/projects/sevenzip/files/LZMA%20SDK/
Latex2e https://fedoraproject.org/wiki/Licensing/Latex2e
Latex2e-translated-notice https://git.savannah.gnu.org/cgit/indent.git/tree/doc/indent.texi?id=a74c6b4ee49397cf330b333da1042bffa60ed14f#n74
Leptonica https://fedoraproject.org/wiki/Licensing/Leptonica
LiLiQ-P-1.1 https://forge.gouv.qc.ca/licence/fr/liliq-v1-1/ http://opensource.org/license/LiLiQ-P-1.1 https://forge.gouv.qc.ca/licence/liliq-p/
LiLiQ-R-1.1 https://www.forge.gouv.qc.ca/participez/licence-logicielle/licence-libre-du-quebec-liliq-en-francais/licence-libre-du-quebec-reciprocite-liliq-r-v1-1/ http://opensource.org/license/LiLiQ-R-1.1 https://forge.gouv.qc.ca/licence/liliq-p
LiLiQ-Rplus-1.1 https://www.forge.gouv.qc.ca/participez/licence-logicielle/licence-libre-du-quebec-liliq-en-francais/licence-libre-du-quebec-reciprocite-forte-liliq-r-v1-1/ http://opensource.org/license/LiLiQ-Rplus-1.1 https://forge.gouv.qc.ca/licence/liliq-r+/
Libpng http://www.libpng.org/pub/png/src/libpng-LICENSE.txt
Linux-OpenIB https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/drivers/infiniband/core/sa.h
Linux-man-pages-1-para https://git.kernel.org/pub/scm/docs/man-pages/man-pages.git/tree/man2/getcpu.2#n4
Linux-man-pages-copyleft https://www.kernel.org/doc/man-pages/licenses.html
Linux-man-pages-copyleft-2-para https://git.kernel.org/pub/scm/docs/man-pages/man-pages.git/tree/man2/move_pages.2#n5 https://git.kernel.org/pub/scm/docs/man-pages/man-pages.git/tree/man2/migrate_pages.2#n8
Linux-man-pages-copyleft-var https://git.kernel.org/pub/scm/docs/man-pages/man-pages.git/tree/man2/set_mempolicy.2#n5
Lucida-Bitmap-Fonts https://gitlab.freedesktop.org/xorg/font/bh-100dpi/-/blob/master/COPYING?ref_type=heads
MIPS https://sourceware.org/cgit/binutils-gdb/tree/include/coff/sym.h#n11
MIT https://opensource.org/license/MIT https://gitlab.freedesktop.org/xorg/xserver/-/blob/dd5c2595a42d3ff0c4f18d9b53d1f6c3fd934fd4/COPYING#L365-389
MIT-0 https://github.com/aws/mit-0 https://romanrm.net/mit-zero https://github.com/awsdocs/aws-cloud9-user-guide/blob/master/LICENSE-SAMPLECODE
MIT-CMU https://fedoraproject.org/wiki/Licensing:MIT?rd=Licensing/MIT#CMU_Style https://github.com/python-pillow/Pillow/blob/fffb426092c8db24a5f4b6df243a8a3c01fb63cd/LICENSE
MIT-Click https://github.com/kohler/t1utils/blob/master/LICENSE
MIT-Festival https://github.com/festvox/flite/blob/master/COPYING https://github.com/festvox/speech_tools/blob/master/COPYING
MIT-Khronos-old https://github.com/KhronosGroup/SPIRV-Cross/blob/main/LICENSES/LicenseRef-KhronosFreeUse.txt
MIT-Modern-Variant https://fedoraproject.org/wiki/Licensing:MIT#Modern_Variants https://ptolemy.berkeley.edu/copyright.htm https://pirlwww.lpl.arizona.edu/resources/guide/software/PerlTk/Tixlic.html
MIT-STK https://github.com/thestk/stk/blob/6aacd357d76250bb7da2b1ddf675651828784bbc/LICENSE
MIT-Wu https://github.com/chromium/octane/blob/master/crypto.js
MIT-advertising https://fedoraproject.org/wiki/Licensing/MIT_With_Advertising
MIT-enna https://fedoraproject.org/wiki/Licensing/MIT#enna
MIT-feh https://fedoraproject.org/wiki/Licensing/MIT#feh
MIT-open-group https://gitlab.freedesktop.org/xorg/app/iceauth/-/blob/master/COPYING https://gitlab.freedesktop.org/xorg/app/xsetroot/-/blob/master/COPYING https://gitlab.freedesktop.org/xorg/app/xauth/-/blob/master/COPYING
MIT-testregex https://github.com/dotnet/runtime/blob/55e1ac7c07df62c4108d4acedf78f77574470ce5/src/libraries/System.Text.RegularExpressions/tests/FunctionalTests/AttRegexTests.cs#L12-L28
MITNFA https://fedoraproject.org/wiki/Licensing/MITNFA
MMIXware https://gitlab.lrz.de/mmix/mmixware/-/blob/master/boilerplate.w
MMPL-1.0.1 https://github.com/BuildCraft/BuildCraft/blob/623d323b1868712f29f4a8b0979a02e8d1835131/LICENSE https://mod-buildcraft.com/MMPL-1.0.txt
MPEG-SSG https://sourceforge.net/p/netpbm/code/HEAD/tree/super_stable/converter/ppm/ppmtompeg/jrevdct.c#l1189
MPL-1.0 http://www.mozilla.org/MPL/MPL-1.0.html https://opensource.org/license/MPL-1.0
MPL-1.1 http://www.mozilla.org/MPL/MPL-1.1.html https://opensource.org/license/MPL-1.1
MPL-2.0 https://www.mozilla.org/MPL/2.0/ https://opensource.org/license/MPL-2.0
MPL-2.0-no-copyleft-exception https://www.mozilla.org/MPL/2.0/ https://opensource.org/license/MPL-2.0
MS-LPL https://www.openhub.net/licenses/mslpl https://github.com/gabegundy/atlserver/blob/master/License.txt https://en.wikipedia.org/wiki/Shared_Source_Initiative#Microsoft_Limited_Public_License_(Ms-LPL)
MS-PL http://www.microsoft.com/opensource/licenses.mspx https://opensource.org/license/MS-PL
MS-RL http://www.microsoft.com/opensource/licenses.mspx https://opensource.org/license/MS-RL
MTLL https://fedoraproject.org/wiki/Licensing/Matrix_Template_Library_License
MVT-1.1 https://license.mvt.re/1.1/ https://docs.mvt.re/en/latest/license/ https://github.com/mvt-project/mvt/blob/main/LICENSE
Mackerras-3-Clause https://github.com/ppp-project/ppp/blob/master/pppd/chap_ms.c#L6-L28
Mackerras-3-Clause-acknowledgment https://github.com/ppp-project/ppp/blob/master/pppd/auth.c#L6-L28
MakeIndex https://fedoraproject.org/wiki/Licensing/MakeIndex
Martin-Birgmeier https://github.com/Perl/perl5/blob/blead/util.c#L6136
McPhee-slideshow https://mirror.las.iastate.edu/tex-archive/graphics/metapost/contrib/macros/slideshow/slideshow.mp
Minpack http://www.netlib.org/minpack/disclaimer https://gitlab.com/libeigen/eigen/-/blob/master/COPYING.MINPACK
MirOS https://opensource.org/license/MirOS
Motosoto https://opensource.org/license/Motosoto
MulanPSL-1.0 https://license.coscl.org.cn/MulanPSL/ https://github.com/yuwenlong/longphp/blob/25dfb70cc2a466dc4bb55ba30901cbce08d164b5/LICENSE
MulanPSL-2.0 https://license.coscl.org.cn/MulanPSL2
Multics https://opensource.org/license/Multics
Mup https://fedoraproject.org/wiki/Licensing/Mup
NAIST-2003 https://enterprise.dejacode.com/licenses/public/naist-2003/#license-text https://github.com/nodejs/node/blob/4a19cc8947b1bba2b2d27816ec3d0edf9b28e503/LICENSE#L343
NASA-1.3 http://ti.arc.nasa.gov/opensource/nosa/ https://opensource.org/license/NASA-1.3
NBPL-1.0 http://www.openldap.org/devel/gitweb.cgi?p=openldap.git;a=blob;f=LICENSE;hb=37b4b3f6cc4bf34e1d3dec61e69914b9819d8894
NCBI-PD https://github.com/ncbi/sra-tools/blob/e8e5b6af4edc460156ad9ce5902d0779cffbf685/LICENSE https://github.com/ncbi/datasets/blob/0ea4cd16b61e5b799d9cc55aecfa016d6c9bd2bf/LICENSE.md https://github.com/ncbi/gprobe/blob/de64d30fee8b4c4013094d7d3139ea89b5dd1ace/LICENSE https://github.com/ncbi/egapx/blob/08930b9dec0c69b2d1a05e5153c7b95ef0a3eb0f/LICENSE https://github.com/ncbi/datasets/blob/master/LICENSE.md
NCGL-UK-2.0 http://www.nationalarchives.gov.uk/doc/non-commercial-government-licence/version/2/
NCL https://gitlab.freedesktop.org/pipewire/pipewire/-/blob/master/src/modules/module-filter-chain/pffft.c?ref_type=heads#L1-52
NCSA http://otm.illinois.edu/uiuc_openSource https://opensource.org/license/NCSA
NGPL https://opensource.org/license/NGPL
NICTA-1.0 https://opensource.apple.com/source/mDNSResponder/mDNSResponder-320.10/mDNSPosix/nss_ReadMe.txt
NIST-PD https://github.com/tcheneau/simpleRPL/blob/e645e69e38dd4e3ccfeceb2db8cba05b7c2e0cd3/LICENSE.txt https://github.com/tcheneau/Routing/blob/f09f46fcfe636107f22f2c98348188a65a135d98/README.md
NIST-PD-TNT https://math.nist.gov/tnt/download.html
NIST-PD-fallback https://github.com/usnistgov/jsip/blob/59700e6926cbe96c5cdae897d9a7d2656b42abe3/LICENSE https://github.com/usnistgov/fipy/blob/86aaa5c2ba2c6f1be19593c5986071cf6568cc34/LICENSE.rst
NIST-Software https://www.nist.gov/open/copyright-fair-use-and-licensing-statements-srd-data-software-and-technical-series-publications https://github.com/open-quantum-safe/liboqs/blob/40b01fdbb270f8614fde30e65d30e9da18c02393/src/common/rand/rand_nist.c#L1-L15
NLOD-1.0 http://data.norge.no/nlod/en/1.0
NLOD-2.0 http://data.norge.no/nlod/en/2.0
NLPL https://fedoraproject.org/wiki/Licensing/NLPL
NOSL http://bits.netizen.com.au/licenses/NOSL/nosl.txt
NPL-1.0 http://www.mozilla.org/MPL/NPL/1.0/
NPL-1.1 http://www.mozilla.org/MPL/NPL/1.1/
NPOSL-3.0 https://opensource.org/license/NPOSL-3.0
NRL http://web.mit.edu/network/isakmp/nrllicense.html
NTIA-PD https://raw.githubusercontent.com/NTIA/itm/refs/heads/master/LICENSE.md https://raw.githubusercontent.com/NTIA/scos-sensor/refs/heads/master/LICENSE.md
NTP https://opensource.org/license/NTP
NTP-0 https://github.com/tytso/e2fsprogs/blob/master/lib/et/et_name.c
Naumen https://opensource.org/license/Naumen
NetCDF http://www.unidata.ucar.edu/software/netcdf/copyright.html
Newsletr https://fedoraproject.org/wiki/Licensing/Newsletr
Nokia https://opensource.org/license/Nokia
Noweb https://fedoraproject.org/wiki/Licensing/Noweb
O-UDA-1.0 https://github.com/microsoft/Open-Use-of-Data-Agreement/blob/v1.0/O-UDA-1.0.md https://cdla.dev/open-use-of-data-agreement-v1-0/
OAR https://sourceware.org/git/?p=newlib-cygwin.git;a=blob;f=newlib/libc/string/strsignal.c;hb=HEAD#l35
OCCT-PL http://www.opencascade.com/content/occt-public-license
OCLC-2.0 http://www.oclc.org/research/activities/software/license/v2final.htm https://opensource.org/license/OCLC-2.0
ODC-By-1.0 https://opendatacommons.org/licenses/by/1.0/
ODbL-1.0 http://www.opendatacommons.org/licenses/odbl/1.0/ https://opendatacommons.org/licenses/odbl/1-0/
OFFIS https://sourceforge.net/p/xmedcon/code/ci/master/tree/libs/dicom/README
OFL-1.0 http://scripts.sil.org/cms/scripts/page.php?item_id=OFL10_web
OFL-1.0-RFN http://scripts.sil.org/cms/scripts/page.php?item_id=OFL10_web
OFL-1.0-no-RFN http://scripts.sil.org/cms/scripts/page.php?item_id=OFL10_web
OFL-1.1 http://scripts.sil.org/cms/scripts/page.php?item_id=OFL_web https://opensource.org/license/OFL-1.1
OFL-1.1-RFN http://scripts.sil.org/cms/scripts/page.php?item_id=OFL_web https://opensource.org/license/OFL-1.1
OFL-1.1-no-RFN http://scripts.sil.org/cms/scripts/page.php?item_id=OFL_web https://opensource.org/license/OFL-1.1
OGC-1.0 https://www.ogc.org/ogc/software/1.0
OGDL-Taiwan-1.0 https://data.gov.tw/license
OGL-Canada-2.0 https://open.canada.ca/en/open-government-licence-canada
OGL-UK-1.0 http://www.nationalarchives.gov.uk/doc/open-government-licence/version/1/
OGL-UK-2.0 http://www.nationalarchives.gov.uk/doc/open-government-licence/version/2/
OGL-UK-3.0 http://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/
OGTSL http://www.opengroup.org/testing/downloads/The_Open_Group_TSL.txt https://opensource.org/license/OGTSL
OLDAP-1.1 http://www.openldap.org/devel/gitweb.cgi?p=openldap.git;a=blob;f=LICENSE;hb=806557a5ad59804ef3a44d5abfbe91d706b0791f
OLDAP-1.2 http://www.openldap.org/devel/gitweb.cgi?p=openldap.git;a=blob;f=LICENSE;hb=42b0383c50c299977b5893ee695cf4e486fb0dc7
OLDAP-1.3 http://www.openldap.org/devel/gitweb.cgi?p=openldap.git;a=blob;f=LICENSE;hb=e5f8117f0ce088d0bd7a8e18ddf37eaa40eb09b1
OLDAP-1.4 http://www.openldap.org/devel/gitweb.cgi?p=openldap.git;a=blob;f=LICENSE;hb=c9f95c2f3f2ffb5e0ae55fe7388af75547660941
OLDAP-2.0 http://www.openldap.org/devel/gitweb.cgi?p=openldap.git;a=blob;f=LICENSE;hb=cbf50f4e1185a21abd4c0a54d3f4341fe28f36ea
OLDAP-2.0.1 http://www.openldap.org/devel/gitweb.cgi?p=openldap.git;a=blob;f=LICENSE;hb=b6d68acd14e51ca3aab4428bf26522aa74873f0e
OLDAP-2.1 http://www.openldap.org/devel/gitweb.cgi?p=openldap.git;a=blob;f=LICENSE;hb=b0d176738e96a0d3b9f85cb51e140a86f21be715
OLDAP-2.2 http://www.openldap.org/devel/gitweb.cgi?p=openldap.git;a=blob;f=LICENSE;hb=470b0c18ec67621c85881b2733057fecf4a1acc3
OLDAP-2.2.1 http://www.openldap.org/devel/gitweb.cgi?p=openldap.git;a=blob;f=LICENSE;hb=4bc786f34b50aa301be6f5600f58a980070f481e
OLDAP-2.2.2 http://www.openldap.org/devel/gitweb.cgi?p=openldap.git;a=blob;f=LICENSE;hb=df2cc1e21eb7c160695f5b7cffd6296c151ba188
OLDAP-2.3 http://www.openldap.org/devel/gitweb.cgi?p=openldap.git;a=blob;f=LICENSE;hb=d32cf54a32d581ab475d23c810b0a7fbaf8d63c3
OLDAP-2.4 http://www.openldap.org/devel/gitweb.cgi?p=openldap.git;a=blob;f=LICENSE;hb=cd1284c4a91a8a380d904eee68d1583f989ed386
OLDAP-2.5 http://www.openldap.org/devel/gitweb.cgi?p=openldap.git;a=blob;f=LICENSE;hb=6852b9d90022e8593c98205413380536b1b5a7cf
OLDAP-2.6 http://www.openldap.org/devel/gitweb.cgi?p=openldap.git;a=blob;f=LICENSE;hb=1cae062821881f41b73012ba816434897abf4205
OLDAP-2.7 http://www.openldap.org/devel/gitweb.cgi?p=openldap.git;a=blob;f=LICENSE;hb=47c2415c1df81556eeb39be6cad458ef87c534a2
OLDAP-2.8 http://www.openldap.org/software/release/license.html
OLFL-1.3 https://openlogisticsfoundation.org/licenses/ https://opensource.org/license/OLFL-1.3
OML https://fedoraproject.org/wiki/Licensing/Open_Market_License
OPL-1.0 http://old.koalateam.com/jackaroo/OPL_1_0.TXT https://fedoraproject.org/wiki/Licensing/Open_Public_License
OPL-UK-3.0 https://www.parliament.uk/site-information/copyright-parliament/open-parliament-licence/
OPUBL-1.0 http://opencontent.org/openpub/ https://www.debian.org/opl https://www.ctan.org/license/opl
OSC-1.0 https://opensource.org/license/OSC-1.0
OSET-PL-2.1 http://www.osetfoundation.org/public-license https://opensource.org/license/OSET-PL-2.1
OSL-1.0 https://opensource.org/license/OSL-1.0
OSL-1.1 https://fedoraproject.org/wiki/Licensing/OSL1.1
OSL-2.0 http://web.archive.org/web/20041020171434/http://www.rosenlaw.com/osl2.0.html
OSL-2.1 http://web.archive.org/web/20050212003940/http://www.rosenlaw.com/osl21.htm https://opensource.org/license/OSL-2.1
OSL-3.0 https://web.archive.org/web/20120101081418/http://rosenlaw.com:80/OSL3.0.htm https://opensource.org/license/OSL-3.0
OSSP https://git.sr.ht/~nabijaczleweli/ossp-var
OpenMDW-1.0 https://raw.githubusercontent.com/OpenMDW/OpenMDW/refs/heads/main/1.0/LICENSE.openmdw https://openmdw.ai/license/
OpenPBS-2.3 https://github.com/adaptivecomputing/torque/blob/master/PBS_License.txt https://www.mcs.anl.gov/research/projects/openpbs/PBS_License.txt
OpenSSL http://www.openssl.org/source/license.html
OpenSSL-standalone https://library.netapp.com/ecm/ecm_download_file/ECMP1196395 https://hstechdocs.helpsystems.com/manuals/globalscape/archive/cuteftp6/open_ssl_license_agreement.htm
OpenVision https://github.com/krb5/krb5/blob/krb5-1.21.2-final/NOTICE#L66-L98 https://web.mit.edu/kerberos/krb5-1.21/doc/mitK5license.html https://fedoraproject.org/wiki/Licensing:MIT#OpenVision_Variant
PADL https://git.openldap.org/openldap/openldap/-/blob/master/libraries/libldap/os-local.c?ref_type=heads#L19-23
PDDL-1.0 http://opendatacommons.org/licenses/pddl/1.0/ https://opendatacommons.org/licenses/pddl/
PHP-3.0 http://www.php.net/license/3_0.txt https://opensource.org/license/PHP-3.0
PHP-3.01 http://www.php.net/license/3_01.txt
PPL https://wiki.p2pfoundation.net/Peer_Production_License http://www.networkcultures.org/_uploads/%233notebook_telekommunist.pdf
PSF-2.0 https://opensource.org/license/PSF-2-0 https://matplotlib.org/stable/project/license.html
ParaType-Free-Font-1.3 https://web.archive.org/web/20161209023955/http://www.paratype.ru/public/pt_openlicense_eng.asp https://metadata.ftp-master.debian.org/changelogs//main/f/fonts-paratype/fonts-paratype_20181108-4_copyright
Parity-6.0.0 https://paritylicense.com/versions/6.0.0.html
Parity-7.0.0 https://paritylicense.com/versions/7.0.0.html
Pixar https://github.com/PixarAnimationStudios/OpenSubdiv/raw/v3_5_0/LICENSE.txt https://graphics.pixar.com/opensubdiv/docs/license.html https://github.com/PixarAnimationStudios/OpenSubdiv/blob/v3_5_0/opensubdiv/version.cpp#L2-L22
Plexus https://fedoraproject.org/wiki/Licensing/Plexus_Classworlds_License
PolyForm-Noncommercial-1.0.0 https://polyformproject.org/licenses/noncommercial/1.0.0
PolyForm-Small-Business-1.0.0 https://polyformproject.org/licenses/small-business/1.0.0
PostgreSQL http://www.postgresql.org/about/licence https://opensource.org/license/PostgreSQL
Python-2.0 https://opensource.org/license/Python-2.0
Python-2.0.1 https://www.python.org/download/releases/2.0.1/license/ https://docs.python.org/3/license.html https://github.com/python/cpython/blob/main/LICENSE https://opensource.org/license/Python-2.0.1
QPL-1.0 http://doc.qt.nokia.com/3.3/license.html https://opensource.org/license/QPL-1.0 https://doc.qt.io/archives/3.3/license.html
QPL-1.0-INRIA-2004 https://github.com/maranget/hevea/blob/master/LICENSE
Qhull https://fedoraproject.org/wiki/Licensing/Qhull
RHeCos-1.1 http://ecos.sourceware.org/old-license.html
RPL-1.1 https://opensource.org/license/RPL-1.1
RPL-1.5 https://opensource.org/license/RPL-1.5
RPSL-1.0 https://helixcommunity.org/content/rpsl https://opensource.org/license/RPSL-1.0
RSA-MD http://www.faqs.org/rfcs/rfc1321.html
RSCPL http://wayback.archive.org/web/20060715140826/http://www.risource.org/RPL/RPL-1.0A.shtml https://opensource.org/license/RSCPL
Rdisc https://fedoraproject.org/wiki/Licensing/Rdisc_License
Ruby https://www.ruby-lang.org/en/about/license.txt
Ruby-pty https://github.com/ruby/ruby/blob/9f6deaa6888a423720b4b127b5314f0ad26cc2e6/ext/pty/pty.c#L775-L786 https://github.com/ruby/ruby/commit/0a64817fb80016030c03518fb9459f63c11605ea#diff-ef5fa30838d6d0cecad9e675cc50b24628cfe2cb277c346053fafcc36c91c204 https://github.com/ruby/ruby/commit/0a64817fb80016030c03518fb9459f63c11605ea#diff-fedf217c1ce44bda01f0a678d3ff8b198bed478754d699c527a698ad933979a0
SAX-PD http://www.saxproject.org/copying.html
SAX-PD-2.0 http://www.saxproject.org/copying.html
SCEA http://research.scea.com/scea_shared_source_license.html
SGI-B-1.0 http://oss.sgi.com/projects/FreeB/SGIFreeSWLicB.1.0.html
SGI-B-1.1 http://oss.sgi.com/projects/FreeB/
SGI-B-2.0 http://oss.sgi.com/projects/FreeB/SGIFreeSWLicB.2.0.pdf
SGI-OpenGL https://gitlab.freedesktop.org/mesa/glw/-/blob/master/README?ref_type=heads
SGMLUG-PM https://gitweb.gentoo.org/repo/gentoo.git/tree/licenses/SGMLUG?id=7d999af4a47bf55e53e54713d98d145f935935c1
SGP4 https://celestrak.org/publications/AIAA/2006-6753/faq.php
SHL-0.5 https://solderpad.org/licenses/SHL-0.5/
SHL-0.51 https://solderpad.org/licenses/SHL-0.51/
SISSL http://www.openoffice.org/licenses/sissl_license.html https://opensource.org/license/SISSL
SISSL-1.2 http://gridscheduler.sourceforge.net/Gridengine_SISSL_license.html
SL https://github.com/mtoyoda/sl/blob/master/LICENSE
SMAIL-GPL https://sources.debian.org/copyright/license/debianutils/4.11.2/
SMLNJ https://www.smlnj.org/license.html
SMPPL https://github.com/dcblake/SMP/blob/master/Documentation/License.txt
SNIA https://fedoraproject.org/wiki/Licensing/SNIA_Public_License
SOFA http://www.iausofa.org/tandc.html
SPL-1.0 https://opensource.org/license/SPL-1.0
SSH-OpenSSH https://github.com/openssh/openssh-portable/blob/1b11ea7c58cd5c59838b5fa574cd456d6047b2d4/LICENCE#L10
SSH-short https://github.com/openssh/openssh-portable/blob/1b11ea7c58cd5c59838b5fa574cd456d6047b2d4/pathnames.h http://web.mit.edu/kolya/.f/root/athena.mit.edu/sipb.mit.edu/project/openssh/OldFiles/src/openssh-2.9.9p2/ssh-add.1 https://joinup.ec.europa.eu/svn/lesoll/trunk/italc/lib/src/dsa_key.cpp
SSLeay-standalone https://www.tq-group.com/filedownloads/files/software-license-conditions/OriginalSSLeay/OriginalSSLeay.pdf
SSPL-1.0 https://www.mongodb.com/licensing/server-side-public-license
SUL-1.0 https://github.com/n8n-io/n8n/blob/master/LICENSE.md
SWL https://fedoraproject.org/wiki/Licensing/SWL
Saxpath https://fedoraproject.org/wiki/Licensing/Saxpath_License
Sendmail http://www.sendmail.com/pdfs/open_source/sendmail_license.pdf https://web.archive.org/web/20160322142305/https://www.sendmail.com/pdfs/open_source/sendmail_license.pdf
Sendmail-8.23 https://www.proofpoint.com/sites/default/files/sendmail-license.pdf https://web.archive.org/web/20181003101040/https://www.proofpoint.com/sites/default/files/sendmail-license.pdf
Sendmail-Open-Source-1.1 https://github.com/trusteddomainproject/OpenDMARC/blob/master/LICENSE.Sendmail
SimPL-2.0 https://opensource.org/license/SiMPL-2.0
Sleepycat https://opensource.org/license/Sleepycat
Soundex https://metacpan.org/release/RJBS/Text-Soundex-3.05/source/Soundex.pm#L3-11
Spencer-86 https://fedoraproject.org/wiki/Licensing/Henry_Spencer_Reg-Ex_Library_License
Spencer-94 https://fedoraproject.org/wiki/Licensing/Henry_Spencer_Reg-Ex_Library_License https://metacpan.org/release/KNOK/File-MMagic-1.30/source/COPYING#L28
Spencer-99 http://www.opensource.apple.com/source/tcl/tcl-5/tcl/generic/regfronts.c
SugarCRM-1.1.3 http://www.sugarcrm.com/crm/SPL
Sun-PPP https://github.com/ppp-project/ppp/blob/master/pppd/eap.c#L7-L16
Sun-PPP-2000 https://github.com/ppp-project/ppp/blob/master/modules/ppp_ahdlc.c#L7-L19
SunPro https://github.com/freebsd/freebsd-src/blob/main/lib/msun/src/e_acosh.c https://github.com/freebsd/freebsd-src/blob/main/lib/msun/src/e_lgammal.c
Symlinks https://www.mail-archive.com/debian-bugs-rc@lists.debian.org/msg11494.html
TAPR-OHL-1.0 https://www.tapr.org/OHL
TCL http://www.tcl.tk/software/tcltk/license.html https://fedoraproject.org/wiki/Licensing/TCL
TCP-wrappers http://rc.quest.com/topics/openssh/license.php#tcpwrappers
TGPPL-1.0 https://fedoraproject.org/wiki/Licensing/TGPPL https://tahoe-lafs.org/trac/tahoe-lafs/browser/trunk/COPYING.TGPPL.rst
TMate http://svnkit.com/license.html
TORQUE-1.1 https://fedoraproject.org/wiki/Licensing/TORQUEv1.1
TOSL https://fedoraproject.org/wiki/Licensing/TOSL
TPDL https://metacpan.org/pod/Time::ParseDate#LICENSE
TPL-1.0 https://fedoraproject.org/wiki/Licensing:ThorPublicLicense
TTWL https://fedoraproject.org/wiki/Licensing/TTWL https://github.com/ap/Text-Tabs/blob/master/lib.modern/Text/Tabs.pm#L148
TTYP0 https://people.mpi-inf.mpg.de/~uwe/misc/uw-ttyp0/
TU-Berlin-1.0 https://github.com/swh/ladspa/blob/7bf6f3799fdba70fda297c2d8fd9f526803d9680/gsm/COPYRIGHT
TU-Berlin-2.0 https://github.com/CorsixTH/deps/blob/fd339a9f526d1d9c9f01ccf39e438a015da50035/licences/libgsm.txt
TekHVC https://gitlab.freedesktop.org/xorg/lib/libx11/-/blob/master/COPYING?ref_type=heads#L138-171
TermReadKey https://github.com/jonathanstowe/TermReadKey/blob/master/README#L9-L10
ThirdEye https://sourceware.org/cgit/binutils-gdb/tree/include/coff/symconst.h#n11
TrustedQSL https://sourceforge.net/p/trustedqsl/tqsl/ci/master/tree/LICENSE.txt
UCAR https://github.com/Unidata/UDUNITS-2/blob/master/COPYRIGHT
UCL-1.0 https://opensource.org/license/UCL-1.0
UMich-Merit https://github.com/radcli/radcli/blob/master/COPYRIGHT#L64
UPL-1.0 https://opensource.org/license/UPL-1.0
URT-RLE https://sourceforge.net/p/netpbm/code/HEAD/tree/super_stable/converter/other/pnmtorle.c https://sourceforge.net/p/netpbm/code/HEAD/tree/super_stable/converter/other/rletopnm.c
Ubuntu-font-1.0 https://ubuntu.com/legal/font-licence https://assets.ubuntu.com/v1/81e5605d-ubuntu-font-licence-1.0.txt
UnRAR https://public.dhe.ibm.com/aix/freeSoftware/aixtoolbox/LICENSES/unRAR.txt
Unicode-3.0 https://www.unicode.org/license.txt
Unicode-DFS-2015 https://web.archive.org/web/20151224134844/http://unicode.org/copyright.html
Unicode-DFS-2016 https://www.unicode.org/license.txt http://web.archive.org/web/20160823201924/http://www.unicode.org/copyright.html#License http://www.unicode.org/copyright.html
Unicode-TOU http://web.archive.org/web/20140704074106/http://www.unicode.org/copyright.html http://www.unicode.org/copyright.html
UnixCrypt https://foss.heptapod.net/python-libs/passlib/-/blob/branch/stable/LICENSE#L70 https://opensource.apple.com/source/JBoss/JBoss-737/jboss-all/jetty/src/main/org/mortbay/util/UnixCrypt.java.auto.html https://archive.eclipse.org/jetty/8.0.1.v20110908/xref/org/eclipse/jetty/http/security/UnixCrypt.html
Unlicense https://unlicense.org/
Unlicense-libtelnet https://github.com/seanmiddleditch/libtelnet/blob/develop/COPYING
Unlicense-libwhirlpool https://github.com/dfateyev/libwhirlpool/blob/master/README#L27
VOSTROM https://fedoraproject.org/wiki/Licensing/VOSTROM
VSL-1.0 https://opensource.org/license/VSL-1.0
Vim http://vimdoc.sourceforge.net/htmldoc/uganda.html
Vixie-Cron https://github.com/vixie/cron/tree/545b3f5246824a9cda5905eeb7cf019c95e66995
W3C http://www.w3.org/Consortium/Legal/2002/copyright-software-20021231.html https://opensource.org/license/W3C
W3C-19980720 http://www.w3.org/Consortium/Legal/copyright-software-19980720.html
W3C-20150513 https://www.w3.org/Consortium/Legal/2015/copyright-software-and-document https://www.w3.org/copyright/software-license-2015/ https://www.w3.org/copyright/software-license-2023/
WTFNMFPL https://github.com/adversary-org/wtfnmf/raw/refs/tags/1.0/COPYING.WTFNMFPL https://github.com/adversary-org/wtfnmf/raw/3f2cd8235a64350a57a51b9739715edaea63ec1a/COPYING.WTFNMFPL-utf8
WTFPL http://www.wtfpl.net/about/ http://sam.zoy.org/wtfpl/COPYING
Watcom-1.0 https://opensource.org/license/Watcom-1.0
Widget-Workshop https://github.com/novnc/noVNC/blob/master/core/crypto/des.js#L24
WordNet https://wordnet.princeton.edu/license-and-commercial-use
Wsuipa https://fedoraproject.org/wiki/Licensing/Wsuipa
X11 http://www.xfree86.org/3.3.6/COPYRIGHT2.html#3
X11-distribute-modifications-variant https://github.com/mirror/ncurses/blob/master/COPYING
X11-no-permit-persons https://gitlab.freedesktop.org/xorg/lib/libxinerama/-/blob/cc22c2f60c3862482562955116d5455263b443dc/COPYING#L44-66
X11-swapped https://github.com/fedeinthemix/chez-srfi/blob/master/srfi/LICENSE
XFree86-1.1 http://www.xfree86.org/current/LICENSE4.html
XSkat https://fedoraproject.org/wiki/Licensing/XSkat_License
Xdebug-1.03 https://github.com/xdebug/xdebug/blob/master/LICENSE
Xerox https://fedoraproject.org/wiki/Licensing/Xerox
Xfig https://github.com/Distrotech/transfig/blob/master/transfig/transfig.c https://fedoraproject.org/wiki/Licensing:MIT#Xfig_Variant https://sourceforge.net/p/mcj/xfig/ci/master/tree/src/Makefile.am
Xnet https://opensource.org/license/Xnet
YPL-1.0 http://www.zimbra.com/license/yahoo_public_license_1.0.html
YPL-1.1 http://www.zimbra.com/license/yahoo_public_license_1.1.html
ZPL-1.1 http://old.zope.org/Resources/License/ZPL-1.1
ZPL-2.0 http://old.zope.org/Resources/License/ZPL-2.0 https://opensource.org/license/ZPL-2.0
ZPL-2.1 http://old.zope.org/Resources/ZPL/
Zed https://fedoraproject.org/wiki/Licensing/Zed
Zeeff ftp://ftp.tin.org/pub/news/utils/newsx/newsx-1.6.tar.gz
Zend-2.0 https://web.archive.org/web/20130517195954/http://www.zend.com/license/2_00.txt
Zimbra-1.3 http://web.archive.org/web/20100302225219/http://www.zimbra.com/license/zimbra-public-license-1-3.html
Zimbra-1.4 http://www.zimbra.com/legal/zimbra-public-license-1-4
Zlib http://www.zlib.net/zlib_license.html https://opensource.org/license/Zlib
any-OSI https://metacpan.org/pod/Exporter::Tidy#LICENSE
any-OSI-perl-modules https://metacpan.org/release/JUERD/Exporter-Tidy-0.09/view/Tidy.pm#LICENSE https://metacpan.org/pod/Qmail::Deliverable::Client#LICENSE https://metacpan.org/pod/Net::MQTT::Simple#LICENSE
atc-game https://github.com/vattam/BSDGames/blob/master/atc/extern.c#L36
bcrypt-Solar-Designer https://github.com/bcrypt-ruby/bcrypt-ruby/blob/master/ext/mri/crypt_blowfish.c
blessing https://www.sqlite.org/src/artifact/e33a4df7e32d742a?ln=4-9 https://sqlite.org/src/artifact/df5091916dbb40e6
bzip2-1.0.6 https://sourceware.org/git/?p=bzip2.git;a=blob;f=LICENSE;hb=bzip2-1.0.6 http://bzip.org/1.0.5/bzip2-manual-1.0.5.html https://sourceware.org/cgit/valgrind/tree/mpi/libmpiwrap.c
check-cvs http://cvs.savannah.gnu.org/viewvc/cvs/ccvs/contrib/check_cvs.in?revision=1.1.4.3&view=markup&pathrev=cvs1-11-23#l2
checkmk https://github.com/libcheck/check/blob/master/checkmk/checkmk.in
copyleft-next-0.3.0 https://github.com/copyleft-next/copyleft-next/blob/master/Releases/copyleft-next-0.3.0
copyleft-next-0.3.1 https://github.com/copyleft-next/copyleft-next/blob/master/Releases/copyleft-next-0.3.1
curl https://github.com/bagder/curl/blob/master/COPYING https://opensource.org/license/curl
cve-tou https://www.cve.org/Legal/TermsOfUse
diffmark https://fedoraproject.org/wiki/Licensing/diffmark
dtoa https://github.com/SWI-Prolog/swipl-devel/blob/master/src/os/dtoa.c https://sourceware.org/git/?p=newlib-cygwin.git;a=blob;f=newlib/libc/stdlib/mprec.h;hb=HEAD
dvipdfm https://fedoraproject.org/wiki/Licensing/dvipdfm
eGenix http://www.egenix.com/products/eGenix.com-Public-License-1.1.0.pdf https://fedoraproject.org/wiki/Licensing/eGenix.com_Public_License_1.1.0
etalab-2.0 https://github.com/DISIC/politique-de-contribution-open-source/blob/master/LICENSE.pdf https://raw.githubusercontent.com/DISIC/politique-de-contribution-open-source/master/LICENSE
fwlw https://mirrors.nic.cz/tex-archive/macros/latex/contrib/fwlw/README
gSOAP-1.3b http://www.cs.fsu.edu/~engelen/license.html
generic-xts https://github.com/mhogomchungu/zuluCrypt/blob/master/external_libraries/tcplay/generic_xts.c
gnuplot https://fedoraproject.org/wiki/Licensing/Gnuplot
gtkbook https://github.com/slogan621/gtkbook https://github.com/oetiker/rrdtool-1.x/blob/master/src/plbasename.c#L8-L11
hdparm https://github.com/Distrotech/hdparm/blob/4517550db29a91420fb2b020349523b1b4512df2/LICENSE.TXT
hyphen-bulgarian https://ctan.math.illinois.edu/systems/texlive/tlnet/archive/hyphen-bulgarian.tar.xz https://gitlab.freedesktop.org/xkeyboard-config/xkeyboard-config/-/blob/959538769bfad6a73bdf34275d46520ec0f9cbb5/COPYING#L176-185
iMatix http://legacy.imatix.com/html/sfl/sfl4.htm#license
jove https://github.com/jonmacs/jove/blob/4_17/LICENSE
libpng-1.6.35 http://www.libpng.org/pub/png/src/libpng-LICENSE.txt
libpng-2.0 http://www.libpng.org/pub/png/src/libpng-LICENSE.txt
libselinux-1.0 https://github.com/SELinuxProject/selinux/blob/master/libselinux/LICENSE
libtiff https://fedoraproject.org/wiki/Licensing/libtiff
libutil-David-Nugent http://web.mit.edu/freebsd/head/lib/libutil/login_ok.3 https://cgit.freedesktop.org/libbsd/tree/man/setproctitle.3bsd
lsof https://github.com/lsof-org/lsof/blob/master/COPYING
magaz https://mirrors.nic.cz/tex-archive/macros/latex/contrib/magaz/magaz.tex https://mirrors.ctan.org/macros/latex/contrib/version/version.sty
mailprio https://fossies.org/linux/sendmail/contrib/mailprio
man2html http://primates.ximian.com/~flucifredi/man/man-1.6g.tar.gz https://github.com/hamano/man2html/blob/master/man2html.c https://docs.oracle.com/cd/E81115_01/html/E81116/licenses.html
metamail https://github.com/Dual-Life/mime-base64/blob/master/Base64.xs#L12
mpi-permissive https://sources.debian.org/src/openmpi/4.1.0-10/ompi/debuggers/msgq_interface.h/?hl=19#L19
mpich2 https://fedoraproject.org/wiki/Licensing/MIT
mplus https://fedoraproject.org/wiki/Licensing:Mplus?rd=Licensing/mplus
ngrep https://github.com/jpr5/ngrep/blob/master/LICENSE
pkgconf https://github.com/pkgconf/pkgconf/blob/master/cli/main.c#L8
pnmstitch https://sourceforge.net/p/netpbm/code/HEAD/tree/super_stable/editor/pnmstitch.c#l2
psfrag https://fedoraproject.org/wiki/Licensing/psfrag
psutils https://fedoraproject.org/wiki/Licensing/psutils
python-ldap https://github.com/python-ldap/python-ldap/blob/main/LICENCE
radvd https://github.com/radvd-project/radvd/blob/master/COPYRIGHT
snprintf https://github.com/openssh/openssh-portable/blob/master/openbsd-compat/bsd-snprintf.c#L2
softSurfer https://github.com/mm2/Little-CMS/blob/master/src/cmssm.c#L207 https://fedoraproject.org/wiki/Licensing/softSurfer
ssh-keyscan https://github.com/openssh/openssh-portable/blob/master/LICENCE#L82
swrule https://ctan.math.utah.edu/ctan/tex-archive/macros/generic/misc/swrule.sty
threeparttable https://fedoraproject.org/wiki/Licensing/Threeparttable
ulem https://mirrors.ctan.org/macros/latex/contrib/ulem/README
w3m https://github.com/tats/w3m/blob/master/COPYING
wwl http://www.db.net/downloads/wwl+db-1.3.tgz
xinetd https://fedoraproject.org/wiki/Licensing/Xinetd_License
xkeyboard-config-Zinoviev https://gitlab.freedesktop.org/xkeyboard-config/xkeyboard-config/-/blob/master/COPYING?ref_type=heads#L178
xlock https://fossies.org/linux/tiff/contrib/ras/ras2tif.c
xpp https://fedoraproject.org/wiki/Licensing/xpp
xzoom https://metadata.ftp-master.debian.org/changelogs//main/x/xzoom/xzoom_0.3-27_copyright
zlib-acknowledgement https://fedoraproject.org/wiki/Licensing/ZlibWithAcknowledgement
`;
/* END generated */

const idSet = (s: string) => new Set(s.split(/\s+/).filter(Boolean));
let spdxLists:
  | {
      licence: Set<string>;
      deprecated: Set<string>;
      exception: Set<string>;
      seeAlso: Map<string, string[]>;
    }
  | undefined;
/** A licence URL as a lookup key: no scheme, www., query, fragment, trailing
 *  slash or .html/.htm/.txt/.php; OSI's /licenses/ path is now /license/. */
export const licenceUrlKey = (u: string) =>
  str(u)
    .toLowerCase()
    .replace(/^[a-z][a-z0-9+.-]*:\/\//, "")
    .replace(/^www\./, "")
    .split(/[?#]/)[0]
    .replace(/\/+$/, "")
    .replace(/\.(html?|txt|php)$/, "")
    .replace(/^opensource\.org\/licenses\//, "opensource.org/license/");
const lists = () => {
  if (spdxLists) return spdxLists;
  const seeAlso = new Map<string, string[]>();
  for (const line of SPDX_SEE_ALSO.split("\n")) {
    const [id, ...urls] = line.split(" ").filter(Boolean);
    for (const u of urls) {
      const k = licenceUrlKey(u);
      const ids = seeAlso.get(k) ?? [];
      if (id && !ids.includes(id)) seeAlso.set(k, [...ids, id]);
    }
  }
  return (spdxLists = {
    licence: idSet(SPDX_LICENCES),
    deprecated: idSet(SPDX_DEPRECATED),
    exception: idSet(SPDX_EXCEPTIONS),
    seeAlso,
  });
};
/** § 6.1 fix: the SPDX ids the list gives this licence URL as seeAlso. */
const suggestFromUrl = (u: string) =>
  [...(lists().seeAlso.get(licenceUrlKey(u)) ?? [])].sort();

/* SPDX spec Annex B: idstring = 1*(ALPHA / DIGIT / "-" / "."). */
const LICENCE_REF = /^(DocumentRef-[A-Za-z0-9.-]+:)?LicenseRef-[A-Za-z0-9.-]+$/;
const ADDITION_REF =
  /^(DocumentRef-[A-Za-z0-9.-]+:)?AdditionRef-[A-Za-z0-9.-]+$/;
const OPERATORS = new Set(["AND", "OR", "WITH"]);

/** TR § 6.1 / SPDX Annex B: null when `expr` is a licence expression whose
 *  identifiers are on the SPDX list or LicenseRefs; "deprecated" when it is,
 *  but uses an identifier the list marks deprecated. Precedence WITH > AND > OR,
 *  operators in either case, identifiers case-insensitive, "+" allowed. After
 *  WITH: a listed exception, AdditionRef or LicenseRef (TR § 6.1: exceptions
 *  are named like licences, ScanCode's LicenseRef-scancode-… included). */
const MAX_DEPTH = 64;
export function licenceExpressionProblem(
  expr: string,
): "unknown" | "exception" | "syntax" | "deprecated" | null {
  const tokens = str(expr).match(/\(|\)|[^\s()]+/g) ?? [];
  let i = 0;
  let depth = 0;
  let unknown = false;
  let exception = false;
  let deprecated = false;
  const isOp = (t?: string) => !!t && OPERATORS.has(t.toUpperCase());
  const at = (op: string) => tokens[i]?.toUpperCase() === op;
  const plain = (t?: string): t is string =>
    !!t && t !== "(" && t !== ")" && !isOp(t);
  const licence = (t: string) => {
    if (LICENCE_REF.test(t)) return;
    const { licence: listed, deprecated: old } = lists();
    for (const id of [t.toLowerCase(), t.replace(/\+$/, "").toLowerCase()]) {
      if (listed.has(id)) return;
      if (old.has(id)) {
        deprecated = true;
        return;
      }
    }
    if (lists().exception.has(t.toLowerCase())) exception = true;
    else unknown = true;
  };
  const simple = (): boolean => {
    const t = tokens[i];
    if (t === "(") {
      // A cap instead of a stack overflow on thousands of "(".
      if (++depth > MAX_DEPTH) return false;
      i++;
      if (!or() || tokens[i] !== ")") return false;
      i++;
      depth--;
      return true;
    }
    if (!plain(t)) return false;
    i++;
    licence(t);
    if (at("WITH")) {
      i++;
      const e = tokens[i];
      if (!plain(e)) return false;
      i++;
      if (
        !ADDITION_REF.test(e) &&
        !LICENCE_REF.test(e) &&
        !lists().exception.has(e.toLowerCase())
      )
        unknown = true;
    }
    return true;
  };
  const and = (): boolean => {
    if (!simple()) return false;
    while (at("AND")) {
      i++;
      if (!simple()) return false;
    }
    return true;
  };
  function or(): boolean {
    if (!and()) return false;
    while (at("OR")) {
      i++;
      if (!and()) return false;
    }
    return true;
  }
  if (!tokens.length || !or() || i !== tokens.length) return "syntax";
  if (unknown) return "unknown";
  if (exception) return "exception";
  return deprecated ? "deprecated" : null;
}

/** A licence value as the SBOM gives it: an identifier or expression, a name, text. */
type LicenceValue = {
  value: string;
  kind: "expr" | "name" | "text" | "own" | "url" | "placeholder";
  /** The licence URL given beside it (CycloneDX license.url). */
  url?: string;
};
/** A licence string as a § 6.1 value: none for empty/NOASSERTION/NONE, a
 *  placeholder shown as such, else the given kind. */
const licenceValue = (
  v: any,
  kind: LicenceValue["kind"],
  url?: string,
): LicenceValue[] =>
  !realLicence(v)
    ? []
    : [
        {
          value: str(v),
          kind: LICENCE_PLACEHOLDER.test(str(v)) ? "placeholder" : kind,
          ...(url ? { url } : {}),
        },
      ];

function licenceIds(rows: Row[]): LicenceIdResult {
  const out: LicenceIdResult = {
    listVersion: SPDX_LIST_VERSION,
    total: 0,
    valid: 0,
    elsewhere: 0,
    deprecated: 0,
    invalid: [],
  };
  for (const r of rows) {
    const values = r.licences ?? [];
    if (!values.length) continue;
    out.total++;
    const bad = new Map<
      string,
      { value: string; problem: LicenceProblem; suggest?: string[] }
    >();
    let old = false;
    for (const v of values) {
      const p =
        v.kind === "own"
          ? null
          : v.kind === "expr"
            ? licenceExpressionProblem(v.value)
            : v.kind;
      if (p === "deprecated") old = true;
      else if (p) {
        const suggest = v.url ? suggestFromUrl(v.url) : [];
        const k = [p, v.value, ...suggest].join("\u0000");
        bad.set(k, {
          value: v.value,
          problem: p,
          ...(suggest.length ? { suggest } : {}),
        });
      }
    }
    if (!bad.size) {
      out.valid++;
      if (old) out.deprecated++;
      continue;
    }
    const list = [...bad.values()];
    if (list.every((x) => ["name", "text", "url"].includes(x.problem)))
      out.elsewhere++;
    out.invalid.push({ label: r.label, values: list });
  }
  return out;
}

type Row = {
  label: string;
  role: Role;
  has: Partial<Record<FieldId, boolean>>;
  elsewhere?: Partial<Record<FieldId, boolean>>;
  /** § 6.1: every licence value other than NOASSERTION/NONE. */
  licences?: LicenceValue[];
};

function tally(
  rows: Row[],
  notApplicable: FieldId[] = [],
  derived: FieldId[] = [],
) {
  const fields: ComponentFieldResult[] = [];
  for (const [kind, ids] of [
    ["required", REQUIRED_FIELDS],
    ["additional", ADDITIONAL_FIELDS],
  ] as const) {
    for (const id of ids) {
      if (notApplicable.includes(id)) {
        fields.push({
          id,
          kind,
          present: 0,
          total: 0,
          missing: [],
          notApplicable: true,
        });
        continue;
      }
      const applies = rows.filter((r) => ROLE_FIELDS[r.role].has(id));
      const missing = applies.filter((r) => !r.has[id]);
      const elsewhere = missing.filter((r) => r.elsewhere?.[id]).length;
      fields.push({
        id,
        kind,
        present: applies.length - missing.length,
        total: applies.length,
        missing: missing.map((r) => r.label),
        ...(elsewhere ? { elsewhere } : {}),
        ...(derived.includes(id) ? { derived: true } : {}),
      });
    }
  }
  const components = rows.map((r) => ({
    label: r.label,
    role: r.role,
    missing: [...REQUIRED_FIELDS, ...ADDITIONAL_FIELDS].filter(
      (id) =>
        !notApplicable.includes(id) &&
        ROLE_FIELDS[r.role].has(id) &&
        !r.has[id],
    ),
  }));
  const roles: Record<Role, number> = { full: 0, logical: 0, referenced: 0 };
  for (const r of rows) roles[r.role]++;
  return { fields, components, roles, licenceIds: licenceIds(rows) };
}

const labelOf = (name: string, version: string, i: number) =>
  name ? (version ? `${name} ${version}` : name) : `#${i + 1}`;

/* ---------------------------------------------------------------- CycloneDX */

const cdxEntityOk = (e: any) =>
  arr(e).some(
    (m) =>
      arr(m?.url).some(isUrl) ||
      arr(m?.contact).some((c: any) => isEmail(c?.email)),
  );

function cdxComponents(doc: any) {
  const out: any[] = [];
  const walk = (c: any) => {
    if (!c || typeof c !== "object") return;
    out.push(c);
    for (const sub of arr(c.components)) walk(sub);
  };
  if (doc?.metadata?.component) walk(doc.metadata.component);
  for (const c of arr(doc?.components)) walk(c);
  return out;
}

const prop = (c: any, name: string) =>
  arr(c?.properties).find((p: any) => str(p?.name) === name);

/* CycloneDX 1.6 licenseChoice: [{license:{id|name, acknowledgement}}] or
   [{expression, acknowledgement}] (one expression at most). */
function cdxLicences(c: any) {
  return arr(c?.licenses).map((l: any) =>
    l?.license
      ? {
          value: str(l.license.id) || str(l.license.name),
          ack: str(l.license.acknowledgement),
        }
      : { value: str(l?.expression), ack: str(l?.acknowledgement) },
  );
}

/* § 6.1: id and expression are identifiers to check; a name or text only is a
   licence given without one. */
const cdxLicenceValues = (c: any): LicenceValue[] =>
  arr(c?.licenses).flatMap((l: any): LicenceValue[] => {
    if (!l?.license) return licenceValue(l?.expression, "expr");
    const id = str(l.license.id);
    const name = str(l.license.name);
    const url = str(l.license.url) || undefined;
    if (id) return licenceValue(id, "expr");
    // TR § 6.1 asks for the identifier, not for a CycloneDX field: an SPDX
    // expression or LicenseRef in name (the only place a LicenseRef with its
    // text can go, license.id takes listed ids only) is an identifier.
    if (name)
      return licenceValue(
        name,
        ["syntax", "unknown"].includes(licenceExpressionProblem(name) ?? "")
          ? "name"
          : "expr",
        url,
      );
    const t = l.license.text;
    const text = str(typeof t === "string" ? t : t?.content);
    if (text)
      return [
        {
          value: text.length > 60 ? `${text.slice(0, 60)}…` : text,
          kind: "text",
          ...(url ? { url } : {}),
        },
      ];
    // A licence given by its URL only still names a licence.
    return url ? [{ value: url, kind: "url", url }] : [];
  });

const LOGICAL_TYPES = new Set([
  "application",
  "framework",
  "operating-system",
  "platform",
  "container",
  "device",
]);

function checkCycloneDx(doc: any, encoding: "json" | "xml"): Report {
  const version = str(doc.specVersion) || "unbekannt";
  const versionOk = /^\d/.test(version) && versionAtLeast(version, [1, 6]);
  const md = doc.metadata ?? {};
  const ts = str(md.timestamp);
  const creatorOk = cdxEntityOk(md.manufacturer);
  const creatorElsewhere =
    !creatorOk &&
    (arr(md.authors).length > 0 ||
      hasText(md.supplier?.name) ||
      arr(md.supplier?.url).some(hasText) ||
      hasText(md.manufacture?.name));

  const sbomFields: SbomFieldResult[] = [
    {
      id: "sbomCreator",
      kind: "required",
      ok: creatorOk,
      ...(creatorElsewhere ? { elsewhere: true } : {}),
    },
    {
      id: "timestamp",
      kind: "required",
      ok: Number.isFinite(Date.parse(ts)),
      ...(ts ? { value: ts } : {}),
    },
    {
      id: "sbomUri",
      kind: "additional",
      ok: isUri(doc.serialNumber),
      ...(hasText(doc.serialNumber) ? { value: str(doc.serialNumber) } : {}),
    },
  ];

  const inGraph = new Set<string>();
  for (const d of arr(doc.dependencies))
    if (hasText(d?.ref)) inGraph.add(str(d.ref));
  // Completeness is stated per ref: compositions list the refs they cover
  // (dependencies/assemblies). "not_specified" states nothing (TR line 499).
  const completeRefs = new Set<string>();
  for (const c of arr(doc.compositions)) {
    const agg = str(c?.aggregate);
    if (!agg || agg === "not_specified") continue;
    for (const r of [...arr(c.dependencies), ...arr(c.assemblies)]) {
      const ref = typeof r === "string" ? r : str(r?.ref);
      if (ref) completeRefs.add(ref);
    }
  }

  const rows: Row[] = cdxComponents(doc).map((c, i) => {
    const ext = arr(c.externalReferences);
    const dist = ext.filter((r: any) => str(r?.type) === "distribution");
    const lic = cdxLicences(c);
    const ack = (a: string) =>
      lic.some((l) => l.ack === a && licenceGiven(l.value));
    const sha512 = (hs: any) =>
      arr(hs).some(
        (h: any) => /^sha-?512$/i.test(str(h?.alg)) && isSha512(h?.content),
      );
    const val = (n: string, allowed: string[]) =>
      allowed.includes(str(prop(c, n)?.value));
    const name = str(c.name);
    const version = str(c.version);
    const ref = str(c["bom-ref"]);
    const filename = hasText(prop(c, "bsi:component:filename")?.value);
    const role: Role = ext.some((r: any) => str(r?.type) === "bom")
      ? "referenced"
      : LOGICAL_TYPES.has(str(c.type)) &&
          !filename &&
          dist.length === 0 &&
          arr(c.hashes).length === 0
        ? "logical"
        : "full";
    const creator = cdxEntityOk(c.manufacturer);
    return {
      label: labelOf(name, version, i),
      role,
      has: {
        creator,
        name: hasText(name),
        version: hasText(version),
        filename,
        // TR Table 9 accepts the dependency graph or nesting: a component
        // that carries components[] (even empty) states what it contains.
        dependencies:
          (!!ref && inGraph.has(ref)) || Array.isArray(c.components),
        completeness: !!ref && completeRefs.has(ref),
        licenceConcluded: ack("concluded"),
        hash: dist.some((r: any) => sha512(r?.hashes)),
        executable: val("bsi:component:executable", [
          "executable",
          "non-executable",
        ]),
        archive: val("bsi:component:archive", ["archive", "no archive"]),
        structured: val("bsi:component:structured", [
          "structured",
          "unstructured",
        ]),
        sourceUri: ext.some(
          (r: any) => str(r?.type) === "source-distribution" && isUri(r?.url),
        ),
        deployableUri: dist.some((r: any) => isUri(r?.url)),
        identifiers:
          /^cpe:/i.test(str(c.cpe)) ||
          /^pkg:/i.test(str(c.purl)) ||
          hasText(c.swid?.tagId),
        licenceDeclared: ack("declared"),
      },
      licences: cdxLicenceValues(c),
      elsewhere: {
        creator:
          !creator &&
          (hasText(c.supplier?.name) ||
            arr(c.supplier?.url).some(hasText) ||
            hasText(c.author) ||
            arr(c.authors).length > 0 ||
            hasText(c.publisher)),
        hash: sha512(c.hashes),
        licenceConcluded:
          lic.some((l) => licenceGiven(l.value)) && !ack("concluded"),
        sourceUri: ext.some(
          (r: any) => str(r?.type) === "vcs" && isUri(r?.url),
        ),
      },
    };
  });

  const { fields, components, roles, licenceIds } = tally(rows);
  const primary = md.component
    ? labelOf(str(md.component.name), str(md.component.version), 0)
    : undefined;
  return {
    format: "cyclonedx",
    encoding,
    version,
    versionOk,
    legacyOk: !versionOk && legacy(ts, version, [1, 5]),
    ownMapping: false,
    ...(primary ? { primary } : {}),
    sbomFields,
    componentCount: rows.length,
    roles,
    sourceArtifacts: 0,
    componentFields: fields,
    components,
    licenceIds,
  };
}

/* ------------------------------------------------------------------- SPDX 3 */

/* Local name of an SPDX 3 type, compact ("software_Package") or IRI
   (".../Software/Package"), from "type" or "@type". */
const localType = (e: any) =>
  arr(e?.type ?? e?.["@type"])
    .map((t) => str(t).split(/[/#_]/).pop() ?? "")
    .join(" ");
const isA = (e: any, t: string) => localType(e).split(" ").includes(t);
const isRel = (e: any) => /Relationship$/.test(localType(e));
const enumVal = (v: any) => str(v).split(/[/#]/).pop() ?? "";

function checkSpdx3(doc: any): Report {
  const graph: any[] = arr(doc["@graph"]);
  const idOf = (e: any) => str(e?.spdxId) || str(e?.["@id"]);
  const byId = new Map<string, any>();
  for (const e of graph) if (idOf(e)) byId.set(idOf(e), e);
  const resolve = (x: any) =>
    x && typeof x === "object" ? x : byId.get(str(x));

  // One pass over the relationships (no per-package scans).
  const fromIdx = new Map<string, any[]>();
  const toIdx = new Map<string, any[]>();
  for (const r of graph.filter(isRel)) {
    const kind = enumVal(r.relationshipType);
    const push = (idx: Map<string, any[]>, k: string) => {
      const list = idx.get(k);
      if (list) list.push(r);
      else idx.set(k, [r]);
    };
    push(fromIdx, `${str(r.from)}|${kind}`);
    for (const t of arr(r.to)) push(toIdx, `${str(t)}|${kind}`);
  }
  const relsFrom = (id: string, kind: string) =>
    fromIdx.get(`${id}|${kind}`) ?? [];
  const relsTo = (id: string, kind: string) => toIdx.get(`${id}|${kind}`) ?? [];
  const targets = (id: string, kind: string) =>
    relsFrom(id, kind).flatMap((r) => arr(r.to).map(resolve).filter(Boolean));

  const agentOk = (a: any) =>
    arr(a?.externalIdentifier ?? a?.externalIdentifiers).some((x: any) => {
      const t = enumVal(x?.externalIdentifierType);
      return (
        (t === "email" && isEmail(x?.identifier)) ||
        ((t === "urlScheme" || t === "other") && isUrl(x?.identifier))
      );
    });

  // CreationInfo: graph nodes and inline objects.
  const infos = [
    ...graph.filter((e) => isA(e, "CreationInfo")),
    ...graph
      .map((e) => e?.creationInfo)
      .filter((ci) => ci && typeof ci === "object"),
  ];
  const creators = infos.flatMap((ci) =>
    arr(ci.createdBy).map(resolve).filter(Boolean),
  );
  const created = infos.map((ci) => str(ci.created)).find(Boolean) ?? "";
  const ctx = JSON.stringify(doc["@context"] ?? "");
  const version =
    infos.map((ci) => str(ci.specVersion)).find(Boolean) ??
    (ctx.match(/rdf\/(\d+\.\d+(?:\.\d+)?)\//) ?? [])[1] ??
    "3";
  const versionOk = versionAtLeast(version, [3, 0, 1]);
  // TR Table 10: the SBOM-URI is the software_Sbom's spdxId; an
  // SpdxDocument stands in when the graph has no Sbom element.
  const doc0 =
    graph.find((e) => isA(e, "Sbom")) ??
    graph.find((e) => isA(e, "SpdxDocument"));

  const sbomFields: SbomFieldResult[] = [
    {
      id: "sbomCreator",
      kind: "required",
      ok: creators.some(agentOk),
      ...(creators.length && !creators.some(agentOk)
        ? { elsewhere: true }
        : {}),
    },
    {
      id: "timestamp",
      kind: "required",
      ok: Number.isFinite(Date.parse(created)),
      ...(created ? { value: created } : {}),
    },
    {
      id: "sbomUri",
      kind: "additional",
      ok: !!doc0 && isUri(idOf(doc0)),
      ...(doc0 ? { value: idOf(doc0) } : {}),
    },
  ];

  // § 5.2.2 and § 6.1: the licence elements a package points at, as identifiers to check.
  const licenceValues = (
    id: string,
    kinds = ["hasConcludedLicense", "hasDeclaredLicense"],
  ): LicenceValue[] =>
    kinds
      .flatMap((k) => relsFrom(id, k).flatMap((r) => arr(r.to)))
      .flatMap((x: any): LicenceValue[] => {
        const t = resolve(x);
        const iri = t ? idOf(t) : str(x);
        if (/NoAssertionLicense$|NoneLicense$/.test(iri)) return [];
        if (t && isA(t, "LicenseExpression")) {
          const e = str(
            t.simplelicensing_licenseExpression ?? t.licenseExpression,
          );
          return licenceValue(e, "expr");
        }
        const listed = iri.match(/^https?:\/\/spdx\.org\/licenses\/([^/#]+)$/);
        if (listed) return [{ value: listed[1], kind: "expr" }];
        if (t && isA(t, "ListedLicense"))
          return [{ value: iri.split(/[/#]/).pop() ?? iri, kind: "expr" }];
        // CustomLicense and licence sets: the document's own licence element.
        return t ? [{ value: iri, kind: "own" }] : [];
      });
  const purposesOf = (f: any) =>
    [
      ...arr(f?.software_primaryPurpose),
      ...arr(f?.software_additionalPurpose),
    ].map(enumVal);
  const sha512 = (e: any) =>
    arr(e?.verifiedUsing).some(
      (h: any) =>
        /^sha512$/i.test(enumVal(h?.algorithm)) && isSha512(h?.hashValue),
    );
  const refLocator = (e: any, types: string[]) =>
    arr(e?.externalRef).some(
      (x: any) =>
        types.includes(enumVal(x?.externalRefType)) &&
        arr(x?.locator).some(isUri),
    );

  const pkgsAll = graph.filter((e) => isA(e, "Package"));
  // A package that generates another artifact (package or file) is that
  // artifact's source, shown as source evidence, not a delivered component.
  const isSource = (p: any) =>
    purposesOf(p).includes("source") ||
    relsFrom(idOf(p), "generates").length > 0;
  const pkgs = pkgsAll.filter((p) => !isSource(p));
  const LOGICAL_PURPOSES = new Set([
    "application",
    "framework",
    "operatingSystem",
    "platform",
    "container",
    "device",
  ]);

  const rows: Row[] = pkgs.map((p, i) => {
    const id = idOf(p);
    const files = targets(id, "hasDistributionArtifact").filter((f) =>
      isA(f, "File"),
    );
    const origin = arr(p.originatedBy).map(resolve).filter(Boolean);
    const sources = relsTo(id, "generates")
      .map((r) => resolve(r.from))
      .filter(Boolean);
    const ownRels = [...relsFrom(id, "contains"), ...relsFrom(id, "dependsOn")];
    const name = str(p.name);
    const version = str(p.software_packageVersion);
    const role: Role =
      files.length === 0 && purposesOf(p).some((x) => LOGICAL_PURPOSES.has(x))
        ? "logical"
        : "full";
    return {
      label: labelOf(name, version, i),
      role,
      has: {
        creator: origin.some(agentOk),
        name: hasText(name),
        version: hasText(version),
        filename: files.some((f) => hasText(f.name)),
        dependencies:
          ownRels.length > 0 ||
          relsTo(id, "contains").length > 0 ||
          relsTo(id, "dependsOn").length > 0,
        completeness: ownRels.some((r) =>
          ["complete", "incomplete", "noAssertion"].includes(
            enumVal(r.completeness),
          ),
        ),
        // Same reading as § 6.1, so an spdx.org/licenses/<id> reference that is
        // not an element of the graph counts in both.
        licenceConcluded: licenceValues(id, ["hasConcludedLicense"]).some(
          (v) => v.kind !== "placeholder",
        ),
        hash: files.some(sha512),
        // TR Table 9: "executable"/"archive" are added only when true, so a
        // distribution file states both by presence or absence (shown as derived).
        executable: files.length > 0,
        archive: files.length > 0,
        // "container" if structured, "firmware" if not: one of them must be there.
        structured: files.some((f) =>
          purposesOf(f).some((x) => x === "container" || x === "firmware"),
        ),
        sourceUri: sources.some((s) =>
          refLocator(s, ["sourceArtifact", "SourceArtifact"]),
        ),
        deployableUri: files.some(
          (f) => refLocator(f, ["binaryArtifact"]) || isUri(f.binaryArtifact),
        ),
        identifiers:
          arr(p.externalIdentifier ?? p.externalIdentifiers).some(
            (x: any) =>
              ["cpe22", "cpe23", "swid", "packageUrl", "packageURL"].includes(
                enumVal(x?.externalIdentifierType),
              ) && hasText(x?.identifier),
          ) || /^pkg:/i.test(str(p.software_packageUrl)),
        licenceDeclared: licenceValues(id, ["hasDeclaredLicense"]).some(
          (v) => v.kind !== "placeholder",
        ),
      },
      licences: licenceValues(id),
      elsewhere: {
        creator: origin.length > 0 && !origin.some(agentOk),
        hash: sha512(p),
        deployableUri: isUri(p.software_downloadLocation),
      },
    };
  });

  const { fields, components, roles, licenceIds } = tally(
    rows,
    [],
    ["executable", "archive"],
  );
  return {
    format: "spdx3",
    encoding: "json",
    version,
    versionOk,
    legacyOk: false,
    ownMapping: false,
    sbomFields,
    componentCount: rows.length,
    roles,
    sourceArtifacts: pkgsAll.length - pkgs.length,
    ...(rows.length === 0
      ? {
          seenTypes: [...new Set(graph.map(localType).filter(Boolean))].slice(
            0,
            12,
          ),
        }
      : {}),
    componentFields: fields,
    components,
    licenceIds,
  };
}

/* ----------------------------------------------------------------- SPDX 2.x */

function checkSpdx2(doc: any): Report {
  const version = str(doc.spdxVersion).replace(/^SPDX-/, "") || "2";
  const ci = doc.creationInfo ?? {};
  const contact = (s: string) => {
    const m = s.match(/\(([^)]*)\)/);
    return (m && isEmail(m[1])) || /https?:\/\/\S+\.\S+/.test(s);
  };
  const people = arr(ci.creators)
    .map(str)
    .filter((c) => /^(Person|Organization):/.test(c));
  const created = str(ci.created);
  const depIds = new Set<string>();
  for (const r of arr(doc.relationships)) {
    if (
      ["DEPENDS_ON", "CONTAINS", "DEPENDENCY_OF", "CONTAINED_BY"].includes(
        str(r?.relationshipType),
      )
    ) {
      depIds.add(str(r.spdxElementId));
      depIds.add(str(r.relatedSpdxElement));
    }
  }

  const sbomFields: SbomFieldResult[] = [
    {
      id: "sbomCreator",
      kind: "required",
      ok: people.some(contact),
      ...(people.length && !people.some(contact) ? { elsewhere: true } : {}),
    },
    {
      id: "timestamp",
      kind: "required",
      ok: Number.isFinite(Date.parse(created)),
      ...(created ? { value: created } : {}),
    },
    {
      id: "sbomUri",
      kind: "additional",
      ok: isUri(doc.documentNamespace),
      ...(hasText(doc.documentNamespace)
        ? { value: str(doc.documentNamespace) }
        : {}),
    },
  ];

  // Entries that are not objects are no packages (a null entry used to crash the check).
  const packages = arr(doc.packages).filter((p: any) => p && typeof p === "object");
  const rows: Row[] = packages.map((p: any, i: number) => {
    const name = str(p.name);
    const version = str(p.versionInfo);
    return {
      label: labelOf(name, version, i),
      role: "full" as Role,
      has: {
        creator: realLicence(p.originator) && contact(str(p.originator)),
        name: hasText(name),
        version: hasText(version),
        filename: hasText(p.packageFileName),
        dependencies: depIds.has(str(p.SPDXID)),
        licenceConcluded: licenceGiven(p.licenseConcluded),
        hash: arr(p.checksums).some(
          (s: any) =>
            str(s?.algorithm).toUpperCase() === "SHA512" &&
            isSha512(s?.checksumValue),
        ),
        sourceUri: isUri(p.sourceInfo),
        deployableUri:
          realLicence(p.downloadLocation) && isUri(p.downloadLocation),
        identifiers: arr(p.externalRefs).some(
          (r: any) =>
            /^(cpe22Type|cpe23Type|purl|swid)$/.test(str(r?.referenceType)) &&
            hasText(r?.referenceLocator),
        ),
        licenceDeclared: licenceGiven(p.licenseDeclared),
      },
      licences: [p.licenseConcluded, p.licenseDeclared].flatMap((v) =>
        licenceValue(v, "expr"),
      ),
      elsewhere: {
        creator: realLicence(p.originator) || realLicence(p.supplier),
      },
    };
  });

  const { fields, components, roles, licenceIds } = tally(rows, [
    "completeness",
    "executable",
    "archive",
    "structured",
  ]);
  return {
    format: "spdx2",
    encoding: "json",
    version,
    versionOk: false,
    legacyOk: legacy(created, version, [2, 2, 1]),
    ownMapping: true,
    sbomFields,
    componentCount: rows.length,
    roles,
    sourceArtifacts: 0,
    componentFields: fields,
    components,
    licenceIds,
  };
}

/* ------------------------------------------------------------ CycloneDX XML */

/* CycloneDX XML read into the JSON shape the checks above use. Uses
   childNodes and localName only, so it runs on a browser DOM and on
   @xmldom/xmldom in the tests. */
function parseCycloneDxXml(dom: Document): any | null {
  const root = dom.documentElement;
  if (!root || root.localName !== "bom") return null;
  const kids = (el: any, name: string): Element[] =>
    el
      ? (Array.from(el.childNodes ?? []) as any[]).filter(
          (c) => c.nodeType === 1 && c.localName === name,
        )
      : [];
  const kid = (el: any, name: string) => kids(el, name)[0];
  const text = (el: any, name: string) =>
    kid(el, name)?.textContent?.trim() ?? "";
  const attr = (el: any, name: string) => el?.getAttribute?.(name) ?? "";
  const entity = (el: any) =>
    el
      ? {
          name: text(el, "name"),
          url: kids(el, "url").map((u) => u.textContent?.trim() ?? ""),
          contact: kids(el, "contact").map((c) => ({
            email: text(c, "email"),
          })),
        }
      : undefined;
  const hashes = (el: any) =>
    kids(kid(el, "hashes"), "hash").map((h) => ({
      alg: attr(h, "alg"),
      content: h.textContent?.trim() ?? "",
    }));
  const component = (c: any): any => ({
    type: attr(c, "type"),
    "bom-ref": attr(c, "bom-ref"),
    name: text(c, "name"),
    version: text(c, "version"),
    cpe: text(c, "cpe"),
    purl: text(c, "purl"),
    swid: kid(c, "swid") ? { tagId: attr(kid(c, "swid"), "tagId") } : undefined,
    author: text(c, "author"),
    publisher: text(c, "publisher"),
    manufacturer: entity(kid(c, "manufacturer")),
    supplier: entity(kid(c, "supplier")),
    hashes: hashes(c),
    licenses: (Array.from(kid(c, "licenses")?.childNodes ?? []) as any[])
      .filter((l) => l.nodeType === 1)
      .map((l) =>
        l.localName === "expression"
          ? {
              expression: l.textContent?.trim() ?? "",
              acknowledgement: attr(l, "acknowledgement"),
            }
          : {
              license: {
                id: text(l, "id"),
                name: text(l, "name"),
                text: text(l, "text"),
                url: text(l, "url"),
                acknowledgement: attr(l, "acknowledgement"),
              },
            },
      ),
    externalReferences: kids(kid(c, "externalReferences"), "reference").map(
      (r) => ({
        type: attr(r, "type"),
        url: text(r, "url"),
        hashes: hashes(r),
      }),
    ),
    properties: kids(kid(c, "properties"), "property").map((p) => ({
      name: attr(p, "name"),
      value: p.textContent?.trim() ?? "",
    })),
    // Only a <components> element states containment; keep its absence
    // absent so the JSON and XML twins give the same dependency count.
    ...(kid(c, "components")
      ? { components: kids(kid(c, "components"), "component").map(component) }
      : {}),
  });
  const md = kid(root, "metadata");
  const ns = root.namespaceURI ?? "";
  return {
    bomFormat: "CycloneDX",
    specVersion: (ns.match(/bom\/(\d+\.\d+)/) ?? [])[1] ?? "",
    serialNumber: attr(root, "serialNumber"),
    metadata: md
      ? {
          timestamp: text(md, "timestamp"),
          manufacturer: entity(kid(md, "manufacturer")),
          supplier: entity(kid(md, "supplier")),
          authors: kids(kid(md, "authors"), "author"),
          component: kid(md, "component")
            ? component(kid(md, "component"))
            : undefined,
        }
      : {},
    components: kids(kid(root, "components"), "component").map(component),
    // Top-level <dependency> elements are the graph's entries; nested ones are
    // their dependsOn targets (CycloneDX XML schema).
    dependencies: kids(kid(root, "dependencies"), "dependency").map((d) => ({
      ref: attr(d, "ref"),
      dependsOn: kids(d, "dependency").map((x) => attr(x, "ref")),
    })),
    compositions: kids(kid(root, "compositions"), "composition").map((c) => ({
      aggregate: text(c, "aggregate"),
      dependencies: kids(kid(c, "dependencies"), "dependency").map((d) =>
        attr(d, "ref"),
      ),
      assemblies: kids(kid(c, "assemblies"), "assembly").map((d) =>
        attr(d, "ref"),
      ),
    })),
  };
}

/* -------------------------------------------------------------------- entry */

/** Check one SBOM document. `parseXml` is injected so node tests can supply a DOM. */
export function checkSbom(
  text: string,
  parseXml?: (xml: string) => Document,
): CheckResult {
  const t = text.replace(/^﻿/, "").trim();
  if (!t) return { ok: false, error: "empty" };
  if (t.startsWith("<")) {
    let dom: Document | null = null;
    try {
      dom = parseXml
        ? parseXml(t)
        : typeof DOMParser !== "undefined"
          ? new DOMParser().parseFromString(t, "application/xml")
          : null;
    } catch {
      return { ok: false, error: "xml-invalid" };
    }
    if (!dom) return { ok: false, error: "xml-unavailable" };
    if (dom.getElementsByTagName("parsererror").length)
      return { ok: false, error: "xml-invalid" };
    const doc = parseCycloneDxXml(dom);
    if (!doc) return { ok: false, error: "xml-not-cyclonedx" };
    return { ok: true, report: checkCycloneDx(doc, "xml") };
  }
  let doc: any;
  try {
    doc = JSON.parse(t);
  } catch {
    return { ok: false, error: "not-json" };
  }
  if (str(doc?.bomFormat) === "CycloneDX" || hasText(doc?.specVersion)) {
    return { ok: true, report: checkCycloneDx(doc, "json") };
  }
  if (
    Array.isArray(doc?.["@graph"]) &&
    /spdx/i.test(JSON.stringify(doc["@context"] ?? ""))
  ) {
    return { ok: true, report: checkSpdx3(doc) };
  }
  if (hasText(doc?.spdxVersion)) return { ok: true, report: checkSpdx2(doc) };
  return { ok: false, error: "unknown-format" };
}
