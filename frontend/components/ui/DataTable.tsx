'use client';

import { useVirtualizer } from '@tanstack/react-virtual';
import { useRef, ReactNode } from 'react';
import { cn } from '@/lib/utils';

interface Column<T> {
  key: keyof T | string;
  header: string;
  render?: (item: T) => ReactNode;
  width?: number;
}

interface DataTableProps<T> {
  data: T[];
  columns: Column<T>[];
  className?: string;
  rowHeight?: number;
  onRowClick?: (item: T) => void;
}

export function DataTable<T extends { id?: string | number }>({
  data,
  columns,
  className,
  rowHeight = 50,
  onRowClick,
}: DataTableProps<T>) {
  const parentRef = useRef<HTMLDivElement>(null);

  const virtualizer = useVirtualizer({
    count: data.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => rowHeight,
    overscan: 10,
  });

  return (
    <div className={cn('glass rounded-xl overflow-hidden', className)}>
      {/* Header */}
      <div className="sticky top-0 z-10 border-b border-theme bg-[color:var(--surface-2)]">
        <div className="flex">
          {columns.map((column) => (
            <div
              key={String(column.key)}
              className="px-[14px] py-[10px] text-[11.5px] font-semibold uppercase tracking-[0.04em] text-text-muted"
              style={{ width: column.width || 'auto', flex: column.width ? 'none' : 1 }}
            >
              {column.header}
            </div>
          ))}
        </div>
      </div>

      {/* Rows */}
      <div className="overflow-auto max-h-[600px] scrollbar-custom" ref={parentRef}>
        <div
          style={{
            height: `${virtualizer.getTotalSize()}px`,
            width: '100%',
            position: 'relative',
          }}
        >
          {virtualizer.getVirtualItems().map((virtualRow) => {
            const item = data[virtualRow.index];
            return (
              <div
                key={virtualRow.key}
                className={cn(
                  'flex border-b border-theme transition-colors hover:bg-[color:var(--surface-2)]',
                  onRowClick && 'cursor-pointer'
                )}
                style={{
                  position: 'absolute',
                  top: 0,
                  left: 0,
                  width: '100%',
                  height: `${virtualRow.size}px`,
                  transform: `translateY(${virtualRow.start}px)`,
                }}
                onClick={() => onRowClick?.(item)}
              >
                {columns.map((column) => (
                  <div
                    key={String(column.key)}
                    className="flex items-center px-[14px] py-[11px] text-[13px] text-text-primary"
                    style={{ width: column.width || 'auto', flex: column.width ? 'none' : 1 }}
                  >
                    {column.render
                      ? column.render(item)
                      : String(item[column.key as keyof T] ?? '')}
                  </div>
                ))}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

