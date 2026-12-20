const fs = require('fs');
const path = require('path');

const packageJson = require('../../package.json');

const readme = fs.readFileSync(path.join(__dirname, '../../README.md'), 'utf8');

describe('CML package metadata', () => {
  it('uses the CML-only bridge entrypoints', () => {
    expect(packageJson.name).toBe('cml-mobile-bridge');
    expect(packageJson.private).toBe(true);
    expect(packageJson.description).toMatch(/CML-backed native module/);

    expect(packageJson.main).toBe('lib/commonjs/cml');
    expect(packageJson.module).toBe('lib/module/cml');
    expect(packageJson.types).toBe('lib/typescript/src/cml.d.ts');
    expect(packageJson['react-native']).toBe('src/cml');
    expect(packageJson.source).toBe('src/cml');
  });

  it('documents the in-tree native module and its local installation', () => {
    expect(readme).toContain('not a separately published or');
    expect(readme).toContain('file:./native/cml');
    expect(packageJson.private).toBe(true);
  });
});
