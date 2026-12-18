# -*- mode: python ; coding: utf-8 -*-

a = Analysis(
    ['PassAudit.pyw'],
    pathex=['.'],
    binaries=[],
    datas=[
        ('assets/passaudit.ico', 'assets'),
        ('assets/passaudit.png', 'assets'),
        ('policy.yaml', '.'),
        ('passaudit.db', '.'),
        ('data/sample_batch.txt', 'data'),
        ('data/sample_wordlist.txt', 'data'),
        ('passaudit/templates/report.html.j2', 'passaudit/templates'),
    ],
    hiddenimports=['passaudit', 'passaudit.gui', 'passaudit.engine', 'passaudit.dictionary', 'passaudit.heuristics', 'passaudit.complexity', 'passaudit.reporting', 'passaudit.config'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['matplotlib', 'numpy', 'pandas', 'scipy', 'torch'],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='PassAudit',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon='assets/passaudit.ico',
)
