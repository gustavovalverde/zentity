import { createReadStream, statSync } from "node:fs";
import { join } from "node:path";
import { Readable } from "node:stream";

import { type NextRequest, NextResponse } from "next/server";

import { env } from "@/env";

const CRS_DIR = env.BB_CRS_PATH;

// CDN filenames → local pre-warmed filenames
const FILE_MAP: Record<string, string> = {
  "g1.dat": "bn254_g1.dat",
  "g1_compressed.dat": "bn254_g1_compressed.dat",
  "g2.dat": "bn254_g2.dat",
  "grumpkin_g1.dat": "grumpkin_g1.flat.dat",
  "grumpkin_g1_v2.dat": "grumpkin_g1_v2.flat.dat",
};

const RANGE_PATTERN = /bytes=(\d+)-(\d*)/;

function resolveLocalFile(requested: string): string | null {
  const mapped = FILE_MAP[requested] ?? requested;
  // Only serve known CRS files
  if (!Object.values(FILE_MAP).includes(mapped)) {
    return null;
  }
  return mapped;
}

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ path: string[] }> }
) {
  const { path } = await params;
  const requested = path.length === 1 ? path[0] : undefined;
  const localFile = requested ? resolveLocalFile(requested) : null;
  if (!localFile) {
    return NextResponse.json({ error: "Not found" }, { status: 404 });
  }

  const filePath = join(CRS_DIR, localFile);

  let stat: ReturnType<typeof statSync>;
  try {
    stat = statSync(filePath);
  } catch {
    return NextResponse.json({ error: "CRS not pre-warmed" }, { status: 404 });
  }

  const rangeHeader = request.headers.get("range");
  if (rangeHeader) {
    const match = RANGE_PATTERN.exec(rangeHeader);
    if (match) {
      const startStr = match[1];
      if (!startStr) {
        return NextResponse.json({ error: "Bad range" }, { status: 416 });
      }
      const start = Number.parseInt(startStr, 10);
      const end = match[2] ? Number.parseInt(match[2], 10) : stat.size - 1;
      const chunkSize = end - start + 1;

      const stream = createReadStream(filePath, { start, end });
      const webStream = Readable.toWeb(stream) as ReadableStream;

      return new Response(webStream, {
        status: 206,
        headers: {
          "Content-Type": "application/octet-stream",
          "Content-Length": String(chunkSize),
          "Content-Range": `bytes ${start}-${end}/${stat.size}`,
          "Accept-Ranges": "bytes",
          "Cache-Control": "public, max-age=31536000, immutable",
        },
      });
    }
  }

  const stream = createReadStream(filePath);
  const webStream = Readable.toWeb(stream) as ReadableStream;

  return new Response(webStream, {
    status: 200,
    headers: {
      "Content-Type": "application/octet-stream",
      "Content-Length": String(stat.size),
      "Accept-Ranges": "bytes",
      "Cache-Control": "public, max-age=31536000, immutable",
    },
  });
}
