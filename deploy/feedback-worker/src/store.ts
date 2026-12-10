// Storage behind the Worker. The D1 implementation is the only code that
// writes to the database. It stores no IP address: the source bucket it
// receives is already a one-hour HMAC (see logic.ts).

import type { D1Like } from "./types.ts";
import { retentionCutoffDay, utcDay } from "./logic.ts";
import type { Rating } from "./logic.ts";

export interface NewReview {
  receiptHash: string;
  day: string;
  rating: Rating;
  comment: string | null;
}

export interface Store {
  /** Count one request for this source in this hour; false when over the limit. */
  bumpSource(bucket: string, window: number, limit: number): Promise<boolean>;
  /** Count one accepted review for this day; false when the global cap is reached. */
  bumpDaily(day: string, cap: number): Promise<boolean>;
  /** Insert the review and its count in one transaction. */
  insertReview(r: NewReview): Promise<void>;
  /** Delete by receipt hash; true if a row was removed. */
  deleteByReceiptHash(hash: string): Promise<boolean>;
  /** Remove expired reviews and short-lived rate rows. */
  purge(nowSeconds: number): Promise<void>;
}

export class D1Store implements Store {
  private readonly db: D1Like;

  constructor(db: D1Like) {
    this.db = db;
  }

  async bumpSource(bucket: string, window: number, limit: number): Promise<boolean> {
    // First request inserts n=1. Later ones increment only while n < limit, so a
    // refused request changes (and writes) nothing.
    // RETURNING yields a row only when a row was written, which is more direct
    // than relying on a change counter.
    const r = await this.db
      .prepare(
        "INSERT INTO rate (bucket, win, n) VALUES (?1, ?2, 1) " +
          "ON CONFLICT (bucket, win) DO UPDATE SET n = n + 1 WHERE n < ?3 RETURNING n",
      )
      .bind(bucket, window, limit)
      .all();
    return r.results.length > 0;
  }

  async bumpDaily(day: string, cap: number): Promise<boolean> {
    const r = await this.db
      .prepare("INSERT INTO daily (day, n) VALUES (?1, 1) ON CONFLICT (day) DO UPDATE SET n = n + 1 WHERE n < ?2 RETURNING n")
      .bind(day, cap)
      .all();
    return r.results.length > 0;
  }

  async insertReview(r: NewReview): Promise<void> {
    await this.db.batch([
      this.db
        .prepare("INSERT INTO reviews (receipt_hash, created_day, rating, comment) VALUES (?1, ?2, ?3, ?4)")
        .bind(r.receiptHash, r.day, r.rating, r.comment),
      this.db
        .prepare("INSERT INTO counts (day, rating, n) VALUES (?1, ?2, 1) ON CONFLICT (day, rating) DO UPDATE SET n = n + 1")
        .bind(r.day, r.rating),
    ]);
  }

  async deleteByReceiptHash(hash: string): Promise<boolean> {
    const r = await this.db
      .prepare("DELETE FROM reviews WHERE receipt_hash = ?1 RETURNING receipt_hash")
      .bind(hash)
      .all();
    return r.results.length > 0;
  }

  async purge(nowSeconds: number): Promise<void> {
    const window = Math.floor(nowSeconds / 3600);
    await this.db.batch([
      this.db.prepare("DELETE FROM reviews WHERE created_day < ?1").bind(retentionCutoffDay(nowSeconds)),
      this.db.prepare("DELETE FROM rate WHERE win < ?1").bind(window - 1),
      this.db.prepare("DELETE FROM daily WHERE day < ?1").bind(utcDay(nowSeconds - 2 * 86400)),
    ]);
  }
}
