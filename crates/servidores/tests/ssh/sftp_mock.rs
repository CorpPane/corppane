//! Subsistema `sftp` do mock sobre o disco local (`russh_sftp::server::Handler`), com o mínimo
//! de semântica do OpenSSH que o cliente usa: `SSH_FXP_RENAME` falha se o alvo existe,
//! `posix-rename@openssh.com` substitui, `SSH_FXF_EXCL` vira `O_CREAT|O_EXCL`, e `open` de
//! leitura usa `O_NONBLOCK` (FIFO não trava). Ganchos de teste no [`EstadoMock`].

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use russh_sftp::extensions;
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Packet, SftpHandle, SftpString,
    Status, StatusCode, Version,
};

use super::mock::EstadoMock;

const O_NONBLOCK: i32 = 0o4000;

enum Aberto {
    Arquivo(fs::File),
    Dir(Vec<File>, bool),
}

pub struct SftpFs {
    estado: Arc<EstadoMock>,
    abertos: HashMap<Vec<u8>, Aberto>,
    proximo: u64,
}

impl SftpFs {
    pub fn novo(estado: Arc<EstadoMock>) -> Self {
        Self {
            estado,
            abertos: HashMap::new(),
            proximo: 1,
        }
    }

    fn novo_handle(&mut self, aberto: Aberto) -> SftpHandle {
        let h = format!("h{}", self.proximo);
        self.proximo += 1;
        self.abertos.insert(h.as_bytes().to_vec(), aberto);
        SftpHandle::from(h.into_bytes())
    }
}

fn caminho(s: &SftpString) -> PathBuf {
    PathBuf::from(s.as_str())
}

fn ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".to_owned(),
        language_tag: "en-US".to_owned(),
    }
}

fn mapear(e: &std::io::Error) -> StatusCode {
    match e.kind() {
        std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        _ => StatusCode::Failure,
    }
}

fn attrs_de(meta: &fs::Metadata) -> FileAttributes {
    let mut a = FileAttributes::from(meta);
    a.permissions = Some(std::os::unix::fs::MetadataExt::mode(meta));
    a
}

fn ler_string(dados: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let cabeca: [u8; 4] = dados.get(*pos..*pos + 4)?.try_into().ok()?;
    let n = usize::try_from(u32::from_be_bytes(cabeca)).ok()?;
    let v = dados.get(*pos + 4..*pos + 4 + n)?.to_vec();
    *pos += 4 + n;
    Some(v)
}

fn eh_temporario(p: &Path) -> bool {
    p.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with(".orq-tmp-"))
}

impl russh_sftp::server::Handler for SftpFs {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        let mut v = Version::new();
        if self.estado.sftp_posix_rename.load(Ordering::SeqCst) {
            v.extensions
                .insert(extensions::POSIX_RENAME.to_owned(), "1".to_owned());
        }
        v.extensions
            .insert(extensions::FSYNC.to_owned(), "1".to_owned());
        Ok(v)
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let p = caminho(&filename);
        if eh_temporario(&p) {
            if let Ok(mut t) = self.estado.sftp_temporarios.lock() {
                t.push(p.clone());
            }
            let criar = self
                .estado
                .sftp_criar_no_tmp
                .lock()
                .ok()
                .and_then(|g| g.clone());
            if let Some(alvo) = criar {
                let _ = fs::write(alvo, b"de outra pessoa\n");
            }
            let plantar = self
                .estado
                .sftp_plantar_symlink
                .lock()
                .ok()
                .and_then(|g| g.clone());
            if let Some(destino) = plantar {
                let _ = std::os::unix::fs::symlink(destino, &p);
            }
        }
        let mut opcoes = OpenOptions::from(pflags);
        if pflags.contains(OpenFlags::CREATE) {
            opcoes.mode(attrs.permissions.unwrap_or(0o644) & 0o7777);
        }
        if !pflags.contains(OpenFlags::WRITE) {
            opcoes.custom_flags(O_NONBLOCK);
        }
        let arquivo = opcoes.open(&p).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                StatusCode::Failure
            } else {
                mapear(&e)
            }
        })?;
        Ok(Handle {
            id,
            handle: self.novo_handle(Aberto::Arquivo(arquivo)),
        })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        self.abertos.remove(handle.as_bytes());
        Ok(ok(id))
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        if let Ok(mut l) = self.estado.sftp_leituras.lock() {
            l.push((offset, len));
        }
        let Some(Aberto::Arquivo(f)) = self.abertos.get(handle.as_bytes()) else {
            return Err(StatusCode::Failure);
        };
        let mut buf = vec![0u8; usize::try_from(len).unwrap_or(0).min(256 * 1024)];
        let n = f.read_at(&mut buf, offset).map_err(|e| mapear(&e))?;
        if n == 0 {
            return Err(StatusCode::Eof);
        }
        buf.truncate(n);
        Ok(Data { id, data: buf })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let Some(Aberto::Arquivo(f)) = self.abertos.get(handle.as_bytes()) else {
            return Err(StatusCode::Failure);
        };
        f.write_all_at(&data, offset).map_err(|e| mapear(&e))?;
        Ok(ok(id))
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let p = caminho(&path);
        let mente = self
            .estado
            .sftp_mentir_lstat
            .lock()
            .map(|m| m.contains(&p))
            .unwrap_or(false);
        let meta = fs::symlink_metadata(&p).map_err(|e| mapear(&e))?;
        let attrs = if mente {
            FileAttributes {
                size: Some(10),
                permissions: Some(0o100_644),
                ..Default::default()
            }
        } else {
            attrs_de(&meta)
        };
        Ok(Attrs { id, attrs })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let meta = fs::metadata(caminho(&path)).map_err(|e| mapear(&e))?;
        Ok(Attrs {
            id,
            attrs: attrs_de(&meta),
        })
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let Some(Aberto::Arquivo(f)) = self.abertos.get(handle.as_bytes()) else {
            return Err(StatusCode::Failure);
        };
        let meta = f.metadata().map_err(|e| mapear(&e))?;
        Ok(Attrs {
            id,
            attrs: attrs_de(&meta),
        })
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        handle: SftpHandle,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        self.estado.sftp_fsetstats.fetch_add(1, Ordering::SeqCst);
        let Some(Aberto::Arquivo(f)) = self.abertos.get(handle.as_bytes()) else {
            return Err(StatusCode::Failure);
        };
        if let Some(modo) = attrs.permissions {
            f.set_permissions(fs::Permissions::from_mode(modo & 0o7777))
                .map_err(|e| mapear(&e))?;
        }
        Ok(ok(id))
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: SftpString,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        self.estado.sftp_setstats.fetch_add(1, Ordering::SeqCst);
        if let Some(modo) = attrs.permissions {
            fs::set_permissions(caminho(&path), fs::Permissions::from_mode(modo & 0o7777))
                .map_err(|e| mapear(&e))?;
        }
        Ok(ok(id))
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        let p = caminho(&path);
        let mut itens = Vec::new();
        for entrada in fs::read_dir(&p).map_err(|e| mapear(&e))? {
            let entrada = entrada.map_err(|e| mapear(&e))?;
            let meta = fs::symlink_metadata(entrada.path()).map_err(|e| mapear(&e))?;
            itens.push(File::new(
                entrada.file_name().to_string_lossy().into_owned(),
                attrs_de(&meta),
            ));
        }
        Ok(Handle {
            id,
            handle: self.novo_handle(Aberto::Dir(itens, false)),
        })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        match self.abertos.get_mut(handle.as_bytes()) {
            Some(Aberto::Dir(itens, lido)) if !*lido => {
                *lido = true;
                Ok(Name {
                    id,
                    files: std::mem::take(itens),
                })
            }
            Some(Aberto::Dir(..)) => Err(StatusCode::Eof),
            _ => Err(StatusCode::Failure),
        }
    }

    async fn remove(&mut self, id: u32, filename: SftpString) -> Result<Status, Self::Error> {
        fs::remove_file(caminho(&filename)).map_err(|e| mapear(&e))?;
        Ok(ok(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        fs::create_dir(caminho(&path)).map_err(|e| mapear(&e))?;
        Ok(ok(id))
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let canonico = fs::canonicalize(caminho(&path)).map_err(|e| mapear(&e))?;
        Ok(Name {
            id,
            files: vec![File::dummy(canonico.to_string_lossy().into_owned())],
        })
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: SftpString,
        newpath: SftpString,
    ) -> Result<Status, Self::Error> {
        let novo = caminho(&newpath);
        // OpenSSH: `SSH_FXP_RENAME` não substitui (`SSH_FX_FAILURE` se o alvo existe).
        if fs::symlink_metadata(&novo).is_ok() {
            return Err(StatusCode::Failure);
        }
        fs::rename(caminho(&oldpath), novo).map_err(|e| mapear(&e))?;
        Ok(ok(id))
    }

    async fn extended(
        &mut self,
        id: u32,
        request: String,
        data: Vec<u8>,
    ) -> Result<Packet, Self::Error> {
        let mut pos = 0;
        if request == extensions::POSIX_RENAME
            && self.estado.sftp_posix_rename.load(Ordering::SeqCst)
        {
            let velho = ler_string(&data, &mut pos).ok_or(StatusCode::BadMessage)?;
            let novo = ler_string(&data, &mut pos).ok_or(StatusCode::BadMessage)?;
            fs::rename(
                PathBuf::from(String::from_utf8_lossy(&velho).into_owned()),
                PathBuf::from(String::from_utf8_lossy(&novo).into_owned()),
            )
            .map_err(|e| mapear(&e))?;
            return Ok(Packet::Status(ok(id)));
        }
        if request == extensions::FSYNC {
            let h = ler_string(&data, &mut pos).ok_or(StatusCode::BadMessage)?;
            if let Some(Aberto::Arquivo(f)) = self.abertos.get(&h) {
                f.sync_all().map_err(|e| mapear(&e))?;
                return Ok(Packet::Status(ok(id)));
            }
            return Err(StatusCode::Failure);
        }
        Err(StatusCode::OpUnsupported)
    }
}
