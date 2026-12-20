/**
 * ims_aka: IMS-AKA on the physical USIM through srsUE's pcsc_usim, for the SIP-over-srsUE runner.
 *
 *   ims_aka [--reader NAME] --info                 {"result":"ok","imsi":"...","mcc":"450","mnc":"06"}
 *   ims_aka [--reader NAME] --rand HEX --autn HEX  {"result":"ok","res":"...","ck":"...","ik":"..."}
 *                                                  {"result":"sync_failure","auts":"..."}
 *                                                  {"result":"auth_failed"}  (USIM MAC failure or card error)
 *
 * stdout carries exactly one JSON line, also on errors. RES/CK/IK are secrets: read it through a pipe, never store it.
 * Everything else goes to stderr: srslog at warning level (info would print K_ASME, debug CK/IK), library console
 * messages and the usage text.
 * Exit status: 0 with an ok, sync_failure or auth_failed line (a card error during AUTHENTICATE is auth_failed);
 *              1 with {"result":"error","reason":...} on a usage error or when the card cannot be initialised or read.
 * It shares the card with a running srsUE: pcsc_usim connects shared, locks multi-APDU sequences with PC/SC
 * transactions and disconnects with SCARD_LEAVE_CARD.
 */

#include "srsran/common/string_helpers.h"
#include "srsue/hdr/stack/upper/pcsc_usim.h"
#include <cctype>
#include <cstdio>
#include <string>
#include <unistd.h>

namespace {

FILE* json = stdout;

// generate_authentication_response() leaves CK/IK in usim_base's protected members
class ims_usim : public srsue::pcsc_usim
{
public:
  using pcsc_usim::pcsc_usim;
  uint8_t* get_ck() { return ck; }
  uint8_t* get_ik() { return ik; }
};

bool parse_hex16(const std::string& hex, uint8_t* out)
{
  if (hex.size() != 32) {
    return false;
  }
  for (size_t i = 0; i < 16; i++) {
    if (not isxdigit(static_cast<unsigned char>(hex[2 * i])) or
        not isxdigit(static_cast<unsigned char>(hex[2 * i + 1]))) {
      return false;
    }
    out[i] = std::stoul(hex.substr(2 * i, 2), nullptr, 16);
  }
  return true;
}

int finish(int ret)
{
  srslog::flush();
  fflush(json);
  return ret;
}

int fail(const char* reason)
{
  fprintf(json, "{\"result\":\"error\",\"reason\":\"%s\"}\n", reason);
  return finish(1);
}

} // namespace

int main(int argc, char** argv)
{
  // srsran::console() writes to stdout: keep the real stdout for the JSON line and point fd 1 at stderr
  fflush(stdout);
  int json_fd = dup(STDOUT_FILENO);
  if (json_fd < 0 or dup2(STDERR_FILENO, STDOUT_FILENO) < 0 or (json = fdopen(json_fd, "w")) == nullptr) {
    perror("ims_aka: redirecting stdout");
    return 1;
  }

  srsue::usim_args_t args;
  args.imei        = "353490069873319"; // pcsc_usim::init requires a 15-digit IMEI; it is not used here
  bool info        = false;
  bool rand_seen   = false;
  bool autn_seen   = false;
  bool usage_error = false;
  std::string rand_hex, autn_hex;
  for (int i = 1; i < argc; i++) {
    std::string arg = argv[i];
    // an option value must be present and must not be the next option
    bool has_value = i + 1 < argc and std::string(argv[i + 1]).compare(0, 2, "--") != 0;
    if (arg == "--info") {
      info = true;
    } else if (arg == "--reader" and has_value) {
      args.reader = argv[++i];
    } else if (arg == "--rand" and has_value) {
      rand_hex  = argv[++i];
      rand_seen = true;
    } else if (arg == "--autn" and has_value) {
      autn_hex  = argv[++i];
      autn_seen = true;
    } else {
      usage_error = true;
    }
  }
  bool    auth = rand_seen or autn_seen;
  uint8_t rand[16], autn[16];
  if (usage_error or info == auth or
      (auth and not(rand_seen and autn_seen and parse_hex16(rand_hex, rand) and parse_hex16(autn_hex, autn)))) {
    fprintf(stderr, "usage: ims_aka [--reader NAME] (--info | --rand <32 hex> --autn <32 hex>)\n");
    fprintf(json, "{\"result\":\"error\",\"reason\":\"usage\"}\n");
    fflush(json);
    return 1;
  }

  srslog::set_default_sink(srslog::fetch_stderr_sink());
  srslog::basic_logger& logger = srslog::fetch_basic_logger("USIM", false);
  logger.set_level(srslog::basic_levels::warning);
  srslog::init();

  ims_usim usim(logger);
  if (usim.init(&args) != SRSRAN_SUCCESS) {
    return fail("usim init");
  }

  if (info) {
    srsran::plmn_id_t plmn;
    if (not usim.get_home_plmn_id(&plmn)) {
      return fail("home plmn");
    }
    std::string mcc, mnc;
    for (uint8_t d : plmn.mcc) {
      mcc += std::to_string(d);
    }
    for (uint8_t i = 0; i < plmn.nof_mnc_digits; i++) {
      mnc += std::to_string(plmn.mnc[i]);
    }
    fprintf(json,
            "{\"result\":\"ok\",\"imsi\":\"%s\",\"mcc\":\"%s\",\"mnc\":\"%s\"}\n",
            usim.get_imsi_str().c_str(),
            mcc.c_str(),
            mnc.c_str());
    return finish(0);
  }

  uint8_t res[16]    = {};
  int     res_len    = 0;
  uint8_t k_asme[32] = {};
  switch (usim.generate_authentication_response(rand, autn, 0, 0, res, &res_len, k_asme)) {
    case srsue::AUTH_OK:
      fprintf(json,
              "{\"result\":\"ok\",\"res\":\"%s\",\"ck\":\"%s\",\"ik\":\"%s\"}\n",
              srsran::hex_string(res, res_len).c_str(),
              srsran::hex_string(usim.get_ck(), CK_LEN).c_str(),
              srsran::hex_string(usim.get_ik(), IK_LEN).c_str());
      break;
    case srsue::AUTH_SYNCH_FAILURE:
      fprintf(json, "{\"result\":\"sync_failure\",\"auts\":\"%s\"}\n", srsran::hex_string(res, res_len).c_str());
      break;
    default:
      fprintf(json, "{\"result\":\"auth_failed\"}\n");
  }
  return finish(0);
}
