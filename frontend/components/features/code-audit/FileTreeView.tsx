'use client';

import { useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, File as FileIcon, Folder, FolderOpen } from 'lucide-react';
import type { CodeAuditFileStat } from '@/lib/api/code-audit';

interface TreeNode {
  name: string;
  path: string;
  isFile: boolean;
  findingCount: number;
  children: Map<string, TreeNode>;
}

/** Pure function: builds a nested tree from flat file_stats paths (split on '/'). */
export function buildFileTree(fileStats: CodeAuditFileStat[]): TreeNode {
  const root: TreeNode = { name: '', path: '', isFile: false, findingCount: 0, children: new Map() };

  for (const stat of fileStats) {
    const parts = stat.path.split('/').filter(Boolean);
    let node = root;
    let accumulatedPath = '';

    parts.forEach((part, idx) => {
      accumulatedPath = accumulatedPath ? `${accumulatedPath}/${part}` : part;
      const isFile = idx === parts.length - 1;

      let child = node.children.get(part);
      if (!child) {
        child = {
          name: part,
          path: accumulatedPath,
          isFile,
          findingCount: 0,
          children: new Map(),
        };
        node.children.set(part, child);
      }
      if (isFile) {
        child.findingCount = stat.finding_count;
      }
      node = child;
    });
  }

  return root;
}

function FindingBadge({ count }: { count: number }) {
  if (count === 0) return null;
  const color =
    count >= 5
      ? 'border-error/35 bg-error/10 text-error'
      : count >= 2
        ? 'border-warning/35 bg-warning/10 text-warning'
        : 'border-accent/35 bg-accent/10 text-accent';
  return (
    <span className={`rounded-full border px-1.5 py-0.5 text-[10px] font-medium ${color}`}>
      {count}
    </span>
  );
}

function TreeNodeRow({
  node,
  depth,
  openPaths,
  onToggle,
  selectedFile,
  onSelectFile,
}: {
  node: TreeNode;
  depth: number;
  openPaths: Set<string>;
  onToggle: (path: string) => void;
  selectedFile: string | null;
  onSelectFile: (path: string) => void;
}) {
  const isOpen = openPaths.has(node.path);
  const children = Array.from(node.children.values()).sort((a, b) => {
    if (a.isFile !== b.isFile) return a.isFile ? 1 : -1;
    return a.name.localeCompare(b.name);
  });

  if (node.isFile) {
    return (
      <button
        onClick={() => onSelectFile(node.path)}
        className={`flex w-full items-center gap-2 rounded px-2 py-1 text-left text-sm transition-colors ${
          selectedFile === node.path
            ? 'bg-accent/15 text-accent'
            : 'text-text-secondary hover:bg-veil/5 hover:text-text-primary'
        }`}
        style={{ paddingLeft: `${depth * 16 + 8}px` }}
      >
        <FileIcon className="h-3.5 w-3.5 shrink-0" />
        <span className="flex-1 truncate">{node.name}</span>
        <FindingBadge count={node.findingCount} />
      </button>
    );
  }

  return (
    <div>
      <button
        onClick={() => onToggle(node.path)}
        className="flex w-full items-center gap-2 rounded px-2 py-1 text-left text-sm text-text-primary hover:bg-veil/5"
        style={{ paddingLeft: `${depth * 16 + 8}px` }}
      >
        {isOpen ? (
          <ChevronDown className="h-3.5 w-3.5 shrink-0" />
        ) : (
          <ChevronRight className="h-3.5 w-3.5 shrink-0" />
        )}
        {isOpen ? (
          <FolderOpen className="h-3.5 w-3.5 shrink-0 text-accent" />
        ) : (
          <Folder className="h-3.5 w-3.5 shrink-0 text-accent" />
        )}
        <span className="truncate">{node.name || '/'}</span>
      </button>
      {isOpen &&
        children.map((child) => (
          <TreeNodeRow
            key={child.path}
            node={child}
            depth={depth + 1}
            openPaths={openPaths}
            onToggle={onToggle}
            selectedFile={selectedFile}
            onSelectFile={onSelectFile}
          />
        ))}
    </div>
  );
}

interface FileTreeViewProps {
  fileStats: CodeAuditFileStat[];
  selectedFile: string | null;
  onSelectFile: (path: string) => void;
}

export function FileTreeView({ fileStats, selectedFile, onSelectFile }: FileTreeViewProps) {
  const tree = useMemo(() => buildFileTree(fileStats), [fileStats]);
  const [openPaths, setOpenPaths] = useState<Set<string>>(() => {
    // Auto-expand top-level directories by default.
    return new Set(Array.from(tree.children.values()).filter((n) => !n.isFile).map((n) => n.path));
  });

  const handleToggle = (path: string) => {
    setOpenPaths((prev) => {
      const next = new Set(prev);
      if (next.has(path)) {
        next.delete(path);
      } else {
        next.add(path);
      }
      return next;
    });
  };

  const topLevel = Array.from(tree.children.values()).sort((a, b) => {
    if (a.isFile !== b.isFile) return a.isFile ? 1 : -1;
    return a.name.localeCompare(b.name);
  });

  if (topLevel.length === 0) {
    return <p className="text-sm text-text-secondary">No files to display.</p>;
  }

  return (
    <div className="max-h-96 overflow-y-auto">
      {topLevel.map((node) => (
        <TreeNodeRow
          key={node.path}
          node={node}
          depth={0}
          openPaths={openPaths}
          onToggle={handleToggle}
          selectedFile={selectedFile}
          onSelectFile={onSelectFile}
        />
      ))}
    </div>
  );
}
