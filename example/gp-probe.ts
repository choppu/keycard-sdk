import { Keycard } from "../dist/index.js"
import pcsclite from "@nonth/pcsclite";
import { Buffer } from "buffer";

const pcsc = pcsclite();

function hx(arr: Uint8Array): string {
  return Buffer.from(arr).toString('hex');
}

pcsc.on('reader', function (reader: any) {
  reader.on('error', function (err: any) {
    throw new Error(err);
  });

  reader.on('status', function (status: any) {
    let changes = reader.state ^ status.state;

    if (!changes) {
      throw new Error("Error");
    }

    if ((changes & reader.SCARD_STATE_PRESENT) && (status.state & reader.SCARD_STATE_PRESENT)) {
      reader.connect({ share_mode: reader.SCARD_SHARE_EXCLUSIVE }, async function (err: any, protocol: any) {
        if (err) {
          throw new Error(err);
        }

        try {
          const channel = new Keycard.PCSCCardChannel(reader, protocol);

          // SELECT ISD (A0 00 00 01 51 00 00 00)
          let selResp = await channel.send(new Keycard.APDUCommand(0x00, 0xa4, 4, 0, new Uint8Array([0xa0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x00])));
          console.log("SELECT ISD sw:", selResp.sw.toString(16));

          // INITIALIZE UPDATE, key version 0
          let initResp = await channel.send(new Keycard.APDUCommand(0x80, 0x50, 0, 0, new Uint8Array(8), true));
          console.log("INITIALIZE UPDATE sw:", initResp.sw.toString(16), "data:", hx(initResp.data ?? new Uint8Array()));

          if (initResp.data && initResp.data.byteLength >= 12) {
            console.log("  echoed key version:", initResp.data[10]);
            console.log("  response length:", initResp.data.byteLength, "(28 = SCP02, longer with key-information data = SCP03)");
          }

          // GET DATA key information template (00 E0)
          let keyInfo = await channel.send(new Keycard.APDUCommand(0x80, 0xca, 0x00, 0xe0, new Uint8Array(0)));
          console.log("key information template sw:", keyInfo.sw.toString(16), "data:", hx(keyInfo.data ?? new Uint8Array()));

          process.exit(0);
        } catch (err) {
          console.log(err);
        }
      });
    }
  });
});
