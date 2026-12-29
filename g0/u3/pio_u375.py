"""PlatformIO side of the U375 signer build (g0/platformio.ini, env u375). The Makefile here is the reference (CI builds
with it): this names the same ST sources, linker script and flags, and drives STM32CubeProgrammer. No lock is ever set."""
import glob, os, re, shutil, subprocess, sys
Import("env")  # noqa: F821
G0 = env.subst("$PROJECT_DIR"); U3 = os.path.join(G0, "u3"); V = os.path.join(U3, "vendor")

def git(*a): return subprocess.run(["git", *a], capture_output=True, text=True)
for name, url, commit in re.findall(r"^get (\S+)\s+(\S+)\s+([0-9a-f]{40})", open(os.path.join(U3, "vendor.sh"), encoding="utf-8").read(), re.M):
    d = os.path.join(V, name)
    if git("-C", d, "rev-parse", "HEAD").stdout.strip() == commit and os.path.isdir(os.path.join(d, ".git")): continue
    print("Fetching ST's %s at %s" % (name, commit[:8])); os.makedirs(d, exist_ok=True)
    for c in (["init", "-q", d], ["-C", d, "fetch", "-q", "--depth", "1", url, commit], ["-C", d, "checkout", "-q", "-f", commit]):
        r = git(*c)
        if r.returncode: sys.exit("git %s failed: %s" % (" ".join(c), r.stderr))
    if git("-C", d, "rev-parse", "HEAD").stdout.strip() != commit: sys.exit(name + " is not at the pinned commit")

mk = open(os.path.join(U3, "Makefile"), encoding="utf-8").read()
hal = re.search(r"^STHAL := \$\(addprefix \S+, (.*?)\)$", mk.replace("\\\n", " "), re.M).group(1).split()
HAL = os.path.join(V, "stm32u3xx-hal-driver"); DEV = os.path.join(V, "cmsis-device-u3")
env.Append(CPPPATH=[U3, os.path.join(HAL, "Inc"), os.path.join(DEV, "Include"), os.path.join(V, "cmsis_core", "CMSIS", "Core", "Include")],
           CCFLAGS=["-mfloat-abi=soft", "-fno-common", "-ffile-prefix-map=%s=g0" % G0],
           LINKFLAGS=["-mfloat-abi=soft", "-nostartfiles", "--specs=nano.specs", "--specs=nosys.specs", "-Wl,--build-id=none"])
env.Replace(LDSCRIPT_PATH=os.path.join(U3, "favilla_u375.ld"))
B = "$BUILD_DIR"
env.BuildSources(os.path.join(B, "hal"), os.path.join(HAL, "Src"), "-<*> " + " ".join("+<stm32u3xx_hal%s>" % s for s in hal))
env.BuildSources(os.path.join(B, "sys"), os.path.join(DEV, "Source", "Templates"), "-<*> +<system_stm32u3xx.c> +<gcc/startup_stm32u375xx.s>")
env.BuildSources(os.path.join(B, "u3"), U3, "-<*> +<u3_crt.c>")

def cli():
    w = [shutil.which("STM32_Programmer_CLI")]
    for p in (os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramFiles(x86)", "")):
        w += glob.glob(os.path.join(p, "STMicroelectronics", "STM32Cube", "STM32CubeProgrammer", "bin", "STM32_Programmer_CLI.exe"))
    w = [x for x in w if x]
    return w[0] if w else "STM32_Programmer_CLI"
P = '"%s" -c port=SWD freq=4000 mode=UR reset=HWrst ' % cli()
env.Replace(UPLOADCMD=P + '-w "$SOURCE" 0x08000000 -v -rst')
env.AddCustomTarget("showoptions", None, P + "-ob displ", "Show option bytes", "Reads them, changes nothing")
env.AddCustomTarget("bootpin", None, P + "-ob nSWBOOT0=0 nBOOT0=1 BOR_LEV=0", "Boot pin", "Start from our flash whatever the I2C pin does")

def handlers(target, source, env):   # as in the Makefile: ours, not the startup file's endless loop
    s = subprocess.run([env.subst("$CC").replace("gcc", "nm"), str(target[0])], capture_output=True, text=True, env=env["ENV"]).stdout
    for h in ("NMI_Handler", "SysTick_Handler", "I2C1_EV_IRQHandler", "I2C1_ER_IRQHandler"):
        if not re.search(r" T %s$" % h, s, re.M): sys.exit(h + " is missing from the image")
env.AddPostAction("$BUILD_DIR/${PROGNAME}.elf", handlers)
