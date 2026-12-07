import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..');

function getTsFiles(dir: string, fileList: string[] = []): string[] {
  const files = fs.readdirSync(dir);
  for (const file of files) {
    const filePath = path.join(dir, file);
    const stat = fs.statSync(filePath);
    if (stat.isDirectory()) {
      if (file !== 'node_modules' && file !== 'dist' && file !== '.git') {
        getTsFiles(filePath, fileList);
      }
    } else if (file.endsWith('.ts') || file.endsWith('.tsx')) {
      fileList.push(filePath);
    }
  }
  return fileList;
}

function checkCircular() {
  const serverDir = path.join(rootDir, 'server');
  const files = getTsFiles(serverDir);
  const graph = new Map<string, string[]>();

  for (const file of files) {
    const content = fs.readFileSync(file, 'utf-8');
    const importRegex = /import\s+(?:[\s\S]*?from\s+)?['"]([^'"]+)['"]/g;
    const imports: string[] = [];
    let match;
    while ((match = importRegex.exec(content)) !== null) {
      const imp = match[1];
      if (imp.startsWith('.')) {
        const resolved = path.resolve(path.dirname(file), imp);
        let target = resolved;
        if (!fs.existsSync(target) && fs.existsSync(target + '.ts')) {
          target += '.ts';
        } else if (fs.existsSync(target) && fs.statSync(target).isDirectory() && fs.existsSync(path.join(target, 'index.ts'))) {
          target = path.join(target, 'index.ts');
        } else if (!target.endsWith('.ts') && fs.existsSync(target + '.tsx')) {
          target += '.tsx';
        }
        imports.push(target);
      }
    }
    graph.set(file, imports);
  }

  let hasCycle = false;
  const visited = new Set<string>();
  const visiting = new Set<string>();

  function dfs(node: string, pathStack: string[]) {
    visiting.add(node);
    pathStack.push(node);

    const neighbors = graph.get(node) || [];
    for (const neighbor of neighbors) {
      if (visiting.has(neighbor)) {
        console.error(`Circular dependency detected: ${pathStack.slice(pathStack.indexOf(neighbor)).join(' -> ')} -> ${neighbor}`);
        hasCycle = true;
      } else if (!visited.has(neighbor)) {
        dfs(neighbor, pathStack);
      }
    }

    pathStack.pop();
    visiting.delete(node);
    visited.add(node);
  }

  for (const file of files) {
    if (!visited.has(file)) {
      dfs(file, []);
    }
  }

  if (hasCycle) {
    console.error('Circular import check FAILED');
    process.exit(1);
  } else {
    console.log('Circular import check PASSED (0 cycles)');
  }
}

checkCircular();
