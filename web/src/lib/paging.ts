import { useEffect } from "react";

/** The last page of a list with `total` items, at least 1. */
export function lastPage(total: number, pageSize: number): number {
  return Math.max(1, Math.ceil(total / pageSize));
}

/**
 * Move back to the last page when the list has shrunk below `page`, for example after deleting the
 * only row of the last page. Acts only on a settled response, so stale data held during a reload
 * does not move the page.
 */
export function useClampedPage(page: number, setPage: (page: number) => void, total: number | undefined, pageSize: number, loading: boolean): void {
  useEffect(() => {
    if (loading || total === undefined) return;
    const last = lastPage(total, pageSize);
    if (page > last) setPage(last);
  }, [page, setPage, total, pageSize, loading]);
}
