var O_RDONLY = 0;
var O_RDWR   = 2;
var O_CREAT  = 512;

var SEEK_SET = 0;
var SEEK_END = 2;

var FAT_MAGIC      = 0xcafebabe;
var FAT_CIGAM      = 0xbebafeca;
var MH_MAGIC       = 0xfeedface;
var MH_CIGAM       = 0xcefaedfe;
var MH_MAGIC_64    = 0xfeedfacf;
var MH_CIGAM_64    = 0xcffaedfe;
var LC_ENCRYPTION_INFO    = 0x21;
var LC_ENCRYPTION_INFO_64 = 0x2C;

// ------------------------------------------------------------------
// Memory helpers — use NativePointer instance methods (Frida 16+)
// ------------------------------------------------------------------

function allocStr(str) { return Memory.allocUtf8String(str); }

function getU32(addr) {
    if (typeof addr === 'number') addr = ptr(addr);
    return addr.readU32();
}

function putU32(addr, n) {
    if (typeof addr === 'number') addr = ptr(addr);
    addr.writeU32(n);
}

function putU64(addr, n) {
    if (typeof addr === 'number') addr = ptr(addr);
    addr.writeU64(n);
}

// ------------------------------------------------------------------
// Export resolver — searches all loaded modules (Frida 16+)
// ------------------------------------------------------------------

function findExport(name) {
    var mods = Process.enumerateModules();
    for (var i = 0; i < mods.length; i++) {
        var addr = mods[i].findExportByName(name);
        if (addr !== null) return addr;
    }
    return null;
}

function nativeFunc(name, ret, args) {
    var addr = findExport(name);
    if (addr === null) { console.log('[frida-ios-dump] cannot find: ' + name); return null; }
    return new NativeFunction(addr, ret, args);
}

var libc = {
    open:    nativeFunc('open',    'int',     ['pointer', 'int', 'int']),
    read:    nativeFunc('read',    'int',     ['int', 'pointer', 'int']),
    write:   nativeFunc('write',   'int',     ['int', 'pointer', 'int']),
    lseek:   nativeFunc('lseek',   'int64',   ['int', 'int64', 'int']),
    close:   nativeFunc('close',   'int',     ['int']),
    remove:  nativeFunc('remove',  'int',     ['pointer']),
    access:  nativeFunc('access',  'int',     ['pointer', 'int']),
    dlopen:  nativeFunc('dlopen',  'pointer', ['pointer', 'int']),
    getenv:  nativeFunc('getenv',  'pointer', ['pointer']),
    NSSearchPathForDirectoriesInDomains: nativeFunc(
        'NSSearchPathForDirectoriesInDomains', 'pointer', ['int', 'int', 'int']
    ),
};

// ------------------------------------------------------------------
// Document directory — ObjC path when available, getenv fallback
// ------------------------------------------------------------------

function getDocumentDir() {
    if (typeof ObjC !== 'undefined' && ObjC.available) {
        var dirs = libc.NSSearchPathForDirectoriesInDomains(9, 1, 1);
        return ObjC.Object(dirs).objectAtIndex_(0).toString();
    }
    var homePtr = libc.getenv(allocStr('HOME'));
    if (homePtr.isNull()) return null;
    return homePtr.readUtf8String() + '/Documents';
}

// ------------------------------------------------------------------
// Module enumeration
// ------------------------------------------------------------------

var appModules = null;

function getAllAppModules() {
    appModules = Process.enumerateModules().filter(function(m) {
        return m.path.indexOf('.app') !== -1;
    });
    return appModules;
}

// ------------------------------------------------------------------
// FAT binary helpers
// ------------------------------------------------------------------

function pad(str, n) {
    return Array(n - str.length + 1).join('0') + str;
}

function swap32(value) {
    var hex = pad(value.toString(16), 8);
    var result = '';
    for (var i = 0; i < hex.length; i += 2) {
        result += hex.charAt(hex.length - i - 2);
        result += hex.charAt(hex.length - i - 1);
    }
    return parseInt(result, 16);
}

// ------------------------------------------------------------------
// Core dump routine
// ------------------------------------------------------------------

function dumpModule(modulePath) {
    if (appModules === null) getAllAppModules();

    var mod = null;
    for (var i = 0; i < appModules.length; i++) {
        if (appModules[i].path.indexOf(modulePath) !== -1) {
            mod = appModules[i];
            break;
        }
    }
    if (mod === null) { console.log('[frida-ios-dump] module not found: ' + modulePath); return null; }

    var modbase  = mod.base;
    var outPath  = getDocumentDir() + '/' + mod.name + '.fid';
    var origPath = mod.path;

    if (!libc.access(allocStr(outPath), 0)) libc.remove(allocStr(outPath));

    var fdOut  = libc.open(allocStr(outPath), O_CREAT | O_RDWR, 0);
    var fdOrig = libc.open(allocStr(origPath), O_RDONLY, 0);

    if (fdOut === -1 || fdOrig === -1) {
        console.log('[frida-ios-dump] cannot open: ' + outPath);
        return null;
    }

    var BUFSIZE = 4096;
    var buf = Memory.alloc(BUFSIZE);
    var curCpuType    = getU32(modbase.add(4));
    var curCpuSubtype = getU32(modbase.add(8));

    libc.read(fdOrig, buf, BUFSIZE);

    var magic = getU32(buf);
    if (magic === FAT_CIGAM || magic === FAT_MAGIC) {
        var off   = 4;
        var archs = swap32(getU32(buf.add(off)));
        var fileOffset = 0, fileSize = 0;

        for (var a = 0; a < archs; a++) {
            if (swap32(getU32(buf.add(off + 4)))  === curCpuType &&
                swap32(getU32(buf.add(off + 8)))  === curCpuSubtype) {
                fileOffset = swap32(getU32(buf.add(off + 12)));
                fileSize   = swap32(getU32(buf.add(off + 16)));
                break;
            }
            off += 20;
        }
        if (fileOffset === 0 || fileSize === 0) { libc.close(fdOut); libc.close(fdOrig); return null; }

        libc.lseek(fdOut,  0,          SEEK_SET);
        libc.lseek(fdOrig, fileOffset, SEEK_SET);
        for (var b = 0; b < parseInt(fileSize / BUFSIZE); b++) {
            libc.read(fdOrig, buf, BUFSIZE);
            libc.write(fdOut, buf, BUFSIZE);
        }
        var rem = fileSize % BUFSIZE;
        if (rem) { libc.read(fdOrig, buf, rem); libc.write(fdOut, buf, rem); }
    } else {
        libc.lseek(fdOrig, 0, SEEK_SET);
        libc.lseek(fdOut,  0, SEEK_SET);
        var n;
        while ((n = libc.read(fdOrig, buf, BUFSIZE)) > 0) libc.write(fdOut, buf, n);
    }

    // Patch LC_ENCRYPTION_INFO* so the binary appears decrypted
    var mhMagic = getU32(modbase);
    var mhSize  = (mhMagic === MH_MAGIC_64 || mhMagic === MH_CIGAM_64) ? 32 : 28;
    var ncmds   = getU32(modbase.add(16));
    var off2    = mhSize;
    var cryptidOffset = -1, cryptOff = 0, cryptSize = 0;

    for (var c = 0; c < ncmds; c++) {
        var cmd     = getU32(modbase.add(off2));
        var cmdsize = getU32(modbase.add(off2 + 4));
        if (cmd === LC_ENCRYPTION_INFO || cmd === LC_ENCRYPTION_INFO_64) {
            cryptidOffset = off2 + 16;
            cryptOff      = getU32(modbase.add(off2 + 8));
            cryptSize     = getU32(modbase.add(off2 + 12));
        }
        off2 += cmdsize;
    }

    if (cryptidOffset !== -1) {
        var zeroBuf = Memory.alloc(8);
        putU64(zeroBuf, 0);
        libc.lseek(fdOut, cryptidOffset, SEEK_SET);
        libc.write(fdOut, zeroBuf, 4);
        libc.lseek(fdOut, cryptOff, SEEK_SET);
        libc.write(fdOut, modbase.add(cryptOff), cryptSize);
    }

    libc.close(fdOut);
    libc.close(fdOrig);
    return outPath;
}

// ------------------------------------------------------------------
// Framework loader (ObjC only — skipped when ObjC is unavailable)
// ------------------------------------------------------------------

function loadAllFrameworks(appPath) {
    var fm        = ObjC.classes.NSFileManager.defaultManager();
    var errPtr    = Memory.alloc(Process.pointerSize);
    errPtr.writePointer(ptr(0));
    var filenames = fm.contentsOfDirectoryAtPath_error_(appPath, errPtr);

    for (var i = 0, l = filenames.count(); i < l; i++) {
        var name     = filenames.objectAtIndex_(i);
        var fullPath = appPath.stringByAppendingPathComponent_(name);

        if (name.hasSuffix_('.framework')) {
            var bundle = ObjC.classes.NSBundle.bundleWithPath_(fullPath);
            if (!bundle.isLoaded()) bundle.load();
        } else if (['.bundle', '.momd', '.strings', '.appex', '.app', '.lproj', '.storyboardc']
                    .some(function(ext) { return name.hasSuffix_(ext); })) {
            continue;
        } else {
            var isDirPtr = Memory.alloc(Process.pointerSize);
            isDirPtr.writePointer(ptr(0));
            fm.fileExistsAtPath_isDirectory_(fullPath, isDirPtr);
            if (isDirPtr.readPointer().toInt32() === 1) {
                loadAllFrameworks(fullPath);
            } else if (name.hasSuffix_('.dylib')) {
                var loaded = appModules.some(function(m) { return m.path.indexOf(name.toString()) !== -1; });
                if (!loaded) libc.dlopen(allocStr(fullPath.UTF8String()), 9);
            }
        }
    }
}

// ------------------------------------------------------------------
// Entry point
// ------------------------------------------------------------------

function handleMessage(message) {
    getAllAppModules();

    var appPath;
    if (typeof ObjC !== 'undefined' && ObjC.available) {
        appPath = ObjC.classes.NSBundle.mainBundle().bundlePath();
        loadAllFrameworks(appPath);
        getAllAppModules();
    } else {
        // ObjC runtime not yet initialized (spawned process) — derive from module path
        var binPath = appModules[0].path;
        appPath = binPath.substring(0, binPath.lastIndexOf('/'));
    }

    for (var i = 0; i < appModules.length; i++) {
        var result = dumpModule(appModules[i].path);
        send({ dump: result, path: appModules[i].path });
    }
    send({ app: appPath.toString() });
    send({ done: true });
    recv(handleMessage);
}

recv(handleMessage);
