#include "srsue/hdr/stack/upper/aka_ipc_server.h"
#include "srsue/hdr/stack/upper/pcsc_usim.h"

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <sys/stat.h>

aka_ipc_server::aka_ipc_server(srsue::pcsc_usim* u, std::string path) : usim(u), sock_path(std::move(path)) {}
aka_ipc_server::~aka_ipc_server() { stop(); }

void aka_ipc_server::start()
{
  if (running.exchange(true)) {
    return;
  }
  th = std::thread(&aka_ipc_server::run, this);
}

void aka_ipc_server::stop()
{
  if (!running.exchange(false)) {
    return;
  }
  if (listen_fd >= 0) {
    ::close(listen_fd);
  }
  listen_fd = -1;
  if (th.joinable()) {
    th.join();
  }
}

static bool read_exact(int fd, uint8_t* buf, size_t n)
{
  size_t off = 0;
  while (off < n) {
    ssize_t r = ::read(fd, buf + off, n - off);
    if (r <= 0) {
      return false;
    }
    off += (size_t)r;
  }
  return true;
}

static bool write_exact(int fd, const uint8_t* buf, size_t n)
{
  size_t off = 0;
  while (off < n) {
    ssize_t w = ::write(fd, buf + off, n - off);
    if (w <= 0) {
      return false;
    }
    off += (size_t)w;
  }
  return true;
}

void aka_ipc_server::run()
{
  ::unlink(sock_path.c_str());

  listen_fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (listen_fd < 0) {
    return;
  }

  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path.c_str());

  if (::bind(listen_fd, (sockaddr*)&addr, sizeof(addr)) < 0) {
    return;
  }
  ::chmod(sock_path.c_str(), 0600);

  if (::listen(listen_fd, 5) < 0) {
    return;
  }

  while (running.load()) {
    int cfd = ::accept(listen_fd, nullptr, nullptr);
    if (cfd < 0) {
      continue;
    }

    uint8_t req[32];
    if (!read_exact(cfd, req, sizeof(req))) {
      ::close(cfd);
      continue;
    }

    uint8_t rand[16], autn[16];
    std::memcpy(rand, req, 16);
    std::memcpy(autn, req + 16, 16);

    uint8_t res[16] = {};
    uint8_t ik[16] = {};
    uint8_t ck[16] = {};
    uint8_t auts[14] = {};
    int res_len = 0;

    srsue::auth_result_t ar = usim->ims_umts_auth(rand, autn, res, &res_len, ik, ck, auts);

    uint8_t status = 2; // 0 OK, 1 SYNC_FAIL, 2 FAIL
    if (ar == srsue::AUTH_OK) {
      status = 0;
    } else if (ar == srsue::AUTH_SYNCH_FAILURE) {
      status = 1;
    }

    uint8_t hdr[2] = {status, (uint8_t)res_len};

    if (status == 0) {
      uint8_t out[2 + 16 + 16 + 16];
      std::memcpy(out, hdr, 2);
      std::memcpy(out + 2, res, 16);
      std::memcpy(out + 2 + 16, ik, 16);
      std::memcpy(out + 2 + 16 + 16, ck, 16);
      write_exact(cfd, out, sizeof(out));
    } else if (status == 1) {
      uint8_t out[2 + 14];
      std::memcpy(out, hdr, 2);
      std::memcpy(out + 2, auts, 14);
      write_exact(cfd, out, sizeof(out));
    } else {
      write_exact(cfd, hdr, sizeof(hdr));
    }

    ::close(cfd);
  }

  ::unlink(sock_path.c_str());
}
