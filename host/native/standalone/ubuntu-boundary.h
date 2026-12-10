/* A host administrator can prepare an Ubuntu package-authenticated dependency
 * receipt. Read it only through protected system directories. The build-time
 * measurements remain the default on installations without such a receipt. */
static void system_owned(int fd, int directory) {
  struct stat st;
  if (fstat(fd, &st) || st.st_uid != 0 || (st.st_mode & 0022) ||
      (!directory && (st.st_mode & (S_ISUID|S_ISGID))) ||
      !(directory ? S_ISDIR(st.st_mode) : S_ISREG(st.st_mode)))
    fail("Ubuntu boundary path must be root-owned and protected");
}
static int system_open(int root, const char *relative, int optional) {
  char name[PATH_MAX];
  if (strlen(relative) >= sizeof name) fail("Ubuntu boundary path too long");
  strcpy(name, relative);
  int fd = dup(root);
  char *save = NULL, *part = strtok_r(name, "/", &save);
  while (part) {
    char *next = strtok_r(NULL, "/", &save);
    if (!strcmp(part,".") || !strcmp(part,"..")) fail("invalid Ubuntu boundary path");
    system_owned(fd, 1);
    int child = openat(fd, part, O_NOFOLLOW|O_RDONLY|O_NONBLOCK|O_CLOEXEC|(next ? O_DIRECTORY : 0));
    int err = errno;
    close(fd);
    if (child < 0) {
      if (optional && err == ENOENT) return -1;
      fail("cannot open protected Ubuntu boundary input");
    }
    fd = child;
    part = next;
  }
  system_owned(fd, 0);
  return fd;
}
static _Noreturn void boundary_refresh(void) {
  fail("Ubuntu sandbox dependencies changed; refresh with sudo /usr/bin/python3 -I tools/prepare-ubuntu-boundary.py");
}
static int ubuntu_boundary(int root) {
  int receipt = system_open(root,"var/lib/kelft/ubuntu-boundary-v1",1);
  if (receipt < 0) return 0;
  FILE *input = fdopen(receipt,"r");
  char names[32][PATH_MAX], line[PATH_MAX+100], hash[65];
  int count=0;
  while (input && fgets(line,sizeof line,input)) {
    unsigned mode; unsigned long long bytes; char extra;
    if (count==32 || sscanf(line,"%64[0-9a-f] %o %llu %4095s %c",hash,&mode,&bytes,names[count],&extra)!=4 ||
        strlen(hash)!=64 || strncmp(names[count],"/usr/",5) || (mode & ~0755U)) boundary_refresh();
    const char *name=names[count]+1;
    int fd=system_open(root,name,0);
    close(fd);
    PinnedFile pin={name,hash,bytes,mode};
    measured(root,&pin,-1);
    count++;
  }
  if (!input || ferror(input) || count<3) boundary_refresh();
  fclose(input);
#if defined(__aarch64__)
  const char *loader="/lib/ld-linux-aarch64.so.1";
#else
  const char *loader="/lib64/ld-linux-x86-64.so.2";
#endif
  char exe[PATH_MAX],ld[PATH_MAX];
  if (!realpath(BWRAP_PATH,exe) || strcmp(exe,names[0]) ||
      !realpath(loader,ld) || strcmp(ld,names[1])) boundary_refresh();
  struct stat preload;
  if (!stat("/etc/ld.so.preload",&preload) ? preload.st_size!=0 : errno!=ENOENT) boundary_refresh();
  /* Re-resolve the launcher's closure with the verified system loader and
   * the same clean environment as supervise(). Reject added or missing DSOs. */
  int out=(int)syscall(SYS_memfd_create,"kelft-loader-list",1);
  if (out<0) fail("Ubuntu loader probe unavailable");
  pid_t child=fork();
  if (child<0) fail("Ubuntu loader probe fork");
  if (!child) {
    struct rlimit bound={65536,65536};
    if (setrlimit(RLIMIT_FSIZE,&bound) || dup2(out,1)<0 || dup2(out,2)<0) _exit(125);
    alarm(5);
    /* Select dependency-only tracing explicitly. glibc 2.39 can otherwise
     * include an unnamed main-program record in --list output. */
    char *args[]={ld,"--list",exe,NULL}, *env[]={"PATH=/usr/bin:/bin","LC_ALL=C","LD_TRACE_LOADED_OBJECTS=1",NULL};
    execve(ld,args,env); _exit(125);
  }
  int status;
  while(waitpid(child,&status,0)<0) if(errno!=EINTR) boundary_refresh();
  if(!WIFEXITED(status)||WEXITSTATUS(status)||lseek(out,0,SEEK_SET)<0) boundary_refresh();
  FILE *list=fdopen(out,"r"); if(!list) boundary_refresh();
  unsigned seen=1;
  while(fgets(line,sizeof line,list)) {
    char *p=line+strspn(line," \t"), *arrow=strstr(p," => ");
    if(!strncmp(p,"linux-vdso.so.1 (",17)) continue;
    if(arrow) p=arrow+4;
    char *end=strchr(p,' ');
    if(!end || *p!='/') boundary_refresh();
    *end=0;
    char resolved[PATH_MAX]; if(!realpath(p,resolved)) boundary_refresh();
    int n=1; while(n<count && strcmp(names[n],resolved)) n++;
    if(n==count || (seen & (1U<<n))) boundary_refresh();
    seen|=1U<<n;
  }
  if(ferror(list)||seen!=(~0U>>(32-count))) boundary_refresh();
  fclose(list);
  return 1;
}
