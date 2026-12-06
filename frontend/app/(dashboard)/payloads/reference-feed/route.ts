import { csvParseRows } from 'd3';

const feedUrl =
  'https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_shellcodes.csv';

export async function GET() {
  try {
    const upstream = await fetch(feedUrl, {
      next: { revalidate: 900 },
      signal: AbortSignal.timeout(10000),
    });
    if (!upstream.ok) throw new Error('Feed request failed');

    const [header, ...records] = csvParseRows(await upstream.text());
    const columns = ['id', 'description', 'platform', 'date_published'];
    const [id, title, platform, published] = columns.map((column) => header?.indexOf(column) ?? -1);
    if ([id, title, platform, published].includes(-1)) throw new Error('Invalid feed header');
    const author = header.indexOf('author');
    const size = header.indexOf('size');
    const updated = header.indexOf('date_updated');

    const entries = records
      .filter((row) => /^\d+$/.test(row[id]) && row[title] && /^\d{4}-\d{2}-\d{2}$/.test(row[published]))
      .map((row) => ({
        id: row[id],
        title: row[title],
        platform: row[platform] || 'Unknown',
        published: row[published],
        author: row[author] || null,
        sizeBytes: /^\d+$/.test(row[size]) ? Number(row[size]) : null,
        updated: /^\d{4}-\d{2}-\d{2}$/.test(row[updated]) ? row[updated] : null,
      }))
      .sort((a, b) => b.published.localeCompare(a.published) || Number(b.id) - Number(a.id));

    return Response.json({ entries: entries.slice(0, 25) });
  } catch {
    return Response.json({ error: 'Exploit-DB feed is temporarily unavailable' }, { status: 502 });
  }
}
