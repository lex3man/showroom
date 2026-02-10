use crate::AppState;
use crate::model::ZipPrepare;
use crate::utils;
use crate::utils::get_config_path_for;
use crate::utils::make_log;
use crate::utils::parse_archive_in_sfx;
use crate::utils::sevenz_error_parse;
use crate::utils::unpack_deb;
use crate::utils::unpack_sfx_exe_7z;
use crate::utils::unpack_sfx_exe_our;
use crate::utils::unpack_sfx_exe_zip;
use crate::utils::unrar_error_parse;
use encrypter::ep::Action;
use encrypter::ep::Args;
use encrypter::ep::DecArg;
use file_format::FileFormat;
use flate2::read::GzDecoder;
use pwhash::bcrypt::hash_with;
use pwhash::bcrypt::BcryptSetup;
use pwhash::bcrypt::BcryptVariant;
use serde::Deserialize;
use std::io::Write;
use sevenz_rust::Password;
use std::ffi::OsStr;
use std::fs;
use std::fs::File;
use std::io::BufReader;
use std::io::Cursor;
use std::process::exit;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::path::Path;
use std::path::PathBuf;
use tar::Archive as TarArchive;
use tauri::command;
use tauri::Window;
use unrar::Archive as UnrarArchive;

use crate::model::ProgressReader;
use crate::model::ZipFinished;
use crate::model::ZipProgress;
use crate::model::ZipStarted;
use crate::responses::CLIResponse;
use crate::responses::CommandError;
use crate::responses::CommandResponse;
use crate::utils::decompress_file_progress;
use crate::utils::decompress_file_with_password_progress;
use crate::utils::encrypter;
use crate::utils::encrypter::ep::arenc;
use crate::utils::extract_to;
use crate::utils::iso_fn;
use crate::utils::open_cab;
use crate::utils::unpack_arj;
use crate::utils::calculate_checksum::calc_checksums;
use crate::utils::get_config_path_for;
use crate::utils::make_log;
use crate::utils::list_zip_sidecar;
use crate::utils::read_sfx_exe;
use crate::utils::read_sfx_exe;
use crate::utils::read_zip;
use crate::utils::sevenz_error_parse;
use encrypter::ep::arenc;
use encrypter::ep::Action;
use encrypter::ep::Args;
use file_format::FileFormat;
use flate2::read::GzDecoder;
use pwhash::bcrypt;
use pwhash::bcrypt::BcryptSetup;
use pwhash::bcrypt::BcryptVariant;
use sevenz_rust::{Archive as SevenZArchive, Password};
use unrar::Archive as UnrarArchive;
use std::ffi::OsStr;
use std::fs;
use std::fs::File;
use std::fs::OpenOptions;
use std::io::BufReader;
use std::io::Read as _;
use std::io::Seek as _;
use std::io::SeekFrom;
use std::io::Write;
use std::path::Path;
use tar::Archive as TarArchive;
use tauri::command;
use tauri::Window;
use zip::result::ZipError;
use zip::ZipArchive;

use crate::model::Obj;
use crate::model::ZipFinished;
use crate::model::{ArchParams, ArchiveContent};
use crate::responses::CommandError;
use crate::responses::CommandResponse;
use crate::utils;
use crate::utils::decode_string;
use crate::utils::encrypter;
use crate::utils::read_arj;
use crate::utils::read_cab;
use crate::utils::read_deb;

#[command]
pub fn look_on_unpack(format: &str, path_to_arch: &str, obj: &str, passwd: &str) -> Result<CommandResponse, CommandError> {
    println!("format: {}, path_to_arch: {}, object: {}, password: {}", format, path_to_arch, obj, passwd);
    let fname = obj.split("/").last().unwrap();
    let outpath = get_config_path_for("tmp_look").join(calc_checksums(Path::new(path_to_arch)).unwrap().sha1);
    fs::create_dir_all(get_config_path_for("tmp_look").join(calc_checksums(Path::new(path_to_arch)).unwrap().sha1)).unwrap();
    // outpath = outpath.join(Path::new(&fname));
    let arch = match File::open(path_to_arch) {
        Ok(a) => a,
        Err(e) => { 
            eprintln!("Faild to open {}", path_to_arch);
            return Err(CommandError::UnexpectedErrorWithMessage(e.to_string()));
        }
    };
    make_log("file watch", &format!("opening {}", obj));
    match format {
        "zip" => {
            let mut archive = match zip::ZipArchive::new(arch) {
                Ok(a) => a,
                Err(_) => {
                    let volsize = std::fs::File::open(path_to_arch)
                        .unwrap()
                        .seek(SeekFrom::End(0))
                        .unwrap();
                    let file = utils::split_file_reader::SplitFile::open(path_to_arch, volsize)
                        .expect("error opening file - read");
                    let reader = BufReader::new(file);
                    let mut archive = ZipArchive::new(reader).unwrap();
                    for i in 0..archive.len() {
                        let file = if passwd.is_empty() {
                            archive.by_index(i)
                        } else {
                            archive.by_index_decrypt(i, passwd.as_bytes())
                        };
                        let mut file = file.map_err(|e| match e {
                            zip::result::ZipError::FileNotFound => CommandError::UnexpectedError,
                            zip::result::ZipError::InvalidPassword => CommandError::WrongPasswordError,
                            _ => {
                                let error = e.to_string();
                                if error.contains(zip::result::ZipError::PASSWORD_REQUIRED) {
                                    return CommandError::EmptyPasswordError;
                                }

                                CommandError::UnexpectedErrorWithMessage(e.to_string())
                            }
                        })?;
                        let path_str = decode_string(file.name_raw());
                        println!("findinig in {}", path_str);
                        let obj2 = obj.split("/").last().unwrap();
                        if path_str.contains(&obj2) {
                            let path_str = decode_string(file.name_raw());
                            println!("{}", path_str);
                            let fname = path_str.split("/").last().unwrap();
                            fs::create_dir_all(get_config_path_for("tmp_look").join(calc_checksums(Path::new(path_to_arch)).unwrap().sha1)).unwrap();
                            let outfile = match OpenOptions::new()
                                .read(true)
                                .write(true)
                                .create(true)
                                .truncate(true)
                                .open(&outpath.join(fname)) {
                                    Ok(f) => f,
                                    Err(e) => { 
                                        eprintln!("{:?}", e.to_string());
                                        return Err(CommandError::UnexpectedErrorWithMessage(e.to_string()));
                                    }
                                };
                            let mut outfile = std::io::BufWriter::new(outfile);
                            let mut buf = vec![0; 1024 * 8];
                            while !buf.is_empty() {
                                match file.read(&mut buf) {
                                    Ok(0) => {
                                        break;
                                    }
                                    Ok(n) => {
                                        let _ = outfile.write(&buf[..n]);
                                        match outfile.flush() {
                                            Ok(_) => {},
                                            Err(e) => {
                                                eprintln!("{:?}", e.to_string());
                                                return Err(CommandError::UnexpectedErrorWithMessage(e.to_string()));
                                            }
                                        };
                                    }
                                    Err(ref e) if e.kind() == ::std::io::ErrorKind::Interrupted => continue,
                                    Err(e) => {
                                        eprintln!("{:?}", e.to_string());
                                        return Err(CommandError::UnexpectedErrorWithMessage(e.to_string()));
                                    }
                                }
                            }
                            break;
                            // todo opening
                        }
                    }
                    return Ok(CommandResponse::new(outpath.join(Path::new(&fname)).to_str().unwrap()))
                }
            };
            for i in 0..archive.len() {
                let file = if passwd.is_empty() {
                    archive.by_index(i)
                } else {
                    archive.by_index_decrypt(i, passwd.as_bytes())
                };
                let mut file = file.map_err(|e| match e {
                    zip::result::ZipError::FileNotFound => CommandError::UnexpectedError,
                    zip::result::ZipError::InvalidPassword => CommandError::WrongPasswordError,
                    _ => {
                        let error = e.to_string();
                        if error.contains(zip::result::ZipError::PASSWORD_REQUIRED) {
                            return CommandError::EmptyPasswordError;
                        }

                        CommandError::UnexpectedErrorWithMessage(e.to_string())
                    }
                })?;
                let path_str = decode_string(file.name_raw());
                println!("findinig in {}", path_str);
                let obj2 = obj.split("/").last().unwrap();
                if path_str.contains(&obj2) {
                    let path_str = decode_string(file.name_raw());
                    println!("{}", path_str);
                    let outfile = match OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .open(&outpath.join(fname)) {
                            Ok(f) => f,
                            Err(e) => { 
                                eprintln!("{:?}", e.to_string());
                                return Err(CommandError::UnexpectedErrorWithMessage(e.to_string()));
                            }
                        };
                    let mut outfile = std::io::BufWriter::new(outfile);
                    let mut buf = vec![0; 1024 * 8];
                    while !buf.is_empty() {
                        match file.read(&mut buf) {
                            Ok(0) => {
                                break;
                            }
                            Ok(n) => {
                                let _ = outfile.write(&buf[..n]);
                                match outfile.flush() {
                                    Ok(_) => {},
                                    Err(e) => {
                                        eprintln!("{:?}", e.to_string());
                                        return Err(CommandError::UnexpectedErrorWithMessage(e.to_string()));
                                    }
                                };
                            }
                            Err(ref e) if e.kind() == ::std::io::ErrorKind::Interrupted => continue,
                            Err(e) => {
                                eprintln!("{:?}", e.to_string());
                                return Err(CommandError::UnexpectedErrorWithMessage(e.to_string()));
                            }
                        }
                    }
                    break;
                    // todo opening
                }
            }
        },
        "rar" => {
            let archive = if !passwd.is_empty() {
                UnrarArchive::with_password(&path_to_arch, &passwd)
            } else {
                UnrarArchive::new(&path_to_arch)
            };
            let mut archive = match archive.open_for_processing() {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("{:?}", e.to_string());
                    return Err(CommandError::UnexpectedErrorWithMessage(e.to_string()));
                }
            };
            let obj2 = obj.split("/").last().unwrap();
            println!("file: {}", obj2);
            while let Some(header) = archive.read_header().expect("look for file in rar") {
                let obj2 = obj.split("/").last().unwrap();
                println!("header: {}", header.entry().filename.to_str().unwrap());
                archive = if header.entry().is_file() && (header.entry().filename.to_str().unwrap() == obj2) {
                    println!("Matching!");
                    header
                        .extract_with_base(&outpath)
                        .unwrap()
                } else {
                    header.skip().unwrap()
                };
            }
        },
        "7z" => {
            let structure: Vec<&str> = obj.split("/").collect();
            let mut readed_file = outpath.clone();
            for i in structure {
                readed_file= readed_file.join(Path::new(i));
            }
            if passwd.is_empty() {
                match sevenz_rust::decompress(arch, &outpath) {
                    Ok (_) => {
                        return Ok(CommandResponse::new(readed_file.to_str().unwrap()));
                    },
                    Err(_) => {
                        let arch = match File::open(get_config_path_for("tmp").join("tmp.7z")) {
                            Ok(r) => r,
                            Err(_) => {
                                return Err(CommandError::UnexpectedError);
                            }
                        };
                        match sevenz_rust::decompress(arch, &outpath) {
                            Ok (_) => {
                                println!("{:?}", outpath.join(Path::new(obj)));
                                return Ok(CommandResponse::new(readed_file.to_str().unwrap()));
                            },
                            Err(_) => {
                                return Err(CommandError::UnexpectedError);
                            }
                        }
                    }
                }
            } else {
                match sevenz_rust::decompress_with_password(arch, &outpath, Password::from(passwd)) {
                    Ok (_) => {
                        return Ok(CommandResponse::new(readed_file.to_str().unwrap()));
                    },
                    Err(_) => {
                        let arch = match File::open(get_config_path_for("tmp").join("tmp.7z")) {
                            Ok(r) => r,
                            Err(_) => {
                                return Err(CommandError::UnexpectedError);
                            }
                        };
                        match sevenz_rust::decompress_with_password(arch, &outpath, Password::from(passwd)) {
                            Ok (_) => {
                                return Ok(CommandResponse::new(readed_file.to_str().unwrap()));
                            },
                            Err(_) => {
                                return Err(CommandError::UnexpectedError);
                            }
                        }
                    }
                }
            }
        },
        _ => {}
    }
    Ok(CommandResponse::new(outpath.join(Path::new(&fname)).to_str().unwrap()))
}

fn get_content(params: ArchParams, win: &Window) -> anyhow::Result<ArchiveContent> {
    let mut objects: Vec<Obj> = Vec::new();
    let file_name = Path::new(&*params.path);

    let timer = std::time::Instant::now();
    let file_extension = match FileFormat::from_file(file_name) {
        Ok(ex) => ex.extension().to_string(),
        Err(_) => file_name
            .extension()
            .and_then(OsStr::to_str)
            .unwrap()
            .to_lowercase(),
    };
    println!(
        "Extension: {:?} elapsed: {:?}",
        file_extension,
        timer.elapsed()
    );

    let mut file = File::open(file_name)?;
    let mut file = BufReader::new(&mut file);
    println!("File opened elapsed: {:?}", timer.elapsed());

    let mut comment = String::new();
    let mut has_password = None;

    match file_extension.as_str() {
        // "elf" => {
        //     read_sfx(file_name, &mut objects, &params.pswd)?;
        // }

        "exe" => {
            // if read_sfx_exe(file_name, &mut objects, &params.pswd).is_ok() {
            if utils::other_sfx::read_sfx_exe(Path::new(file_name), &mut objects, &params.pswd).is_ok() {
            } else if let Ok(pass) = read_zip(&mut file, &mut objects, &mut comment) {
                has_password = pass;
            } else {
                if let Err(_) = read_rar(&mut objects, &params.path, &params.pswd, &mut has_password) {
                    match read_sfx_exe(file_name, &mut objects, &params.pswd) {
                        Ok(_) => {},
                        Err(_) => {},
                    };
                };
            }
        }

        "iso" => {
            use crate::utils::iso_fn;
            iso_fn::lookup(file_name, &mut objects, win);
        }

        "arj" => {
            if let Err(err) = read_arj(file, &mut objects) {
                eprintln!("{:?}", err);
                return Err(CommandError::UnexpectedErrorWithMessage(err.to_string()).into());
            }
        }
        "cab" => {
            if let Err(err) = read_cab(file_name, &mut objects) {
                eprintln!("{:?}", err);
                return Err(CommandError::UnexpectedErrorWithMessage(err.to_string()).into());
            }
        }
        "deb" => {
            if let Err(err) = read_deb(file_name, &mut objects) {
                eprintln!("{:?}", err);
                return Err(CommandError::UnexpectedErrorWithMessage(err.to_string()).into());
            }
        }
        "part" => {
            let volsize = std::fs::File::open(file_name)
                .unwrap()
                .seek(SeekFrom::End(0))
                .unwrap();
            let file = utils::split_file_reader::SplitFile::open(file_name, volsize)
                .expect("error opening file - read");
            let reader = BufReader::new(file);
            let mut archive = ZipArchive::new(reader).unwrap();

            for i in 0..archive.len() {
                let file = if !(*params.pswd).is_empty() {
                    archive.by_index_decrypt(i, params.pswd.as_bytes())?
                } else {
                    archive.by_index(i)?
                };

                let o_type = match file.is_dir() {
                    true => String::from("Папка"),
                    false => String::from("Файл"),
                };

                let path_str = decode_string(file.name_raw());

                objects.push(Obj {
                    name: path_str,
                    obj_type: o_type,
                    size: (file.size() / 1024).to_string(),
                    path: String::from("/"),
                    for_delete: false,
                })
            }
        }

        "7z" => {
            let pass = Password::from(&*params.pswd);
            let reader = (if pass.is_empty() {
                SevenZArchive::open(&params.path)
            } else {
                SevenZArchive::open_with_password(&params.path, &pass)
            })
            .map_err(sevenz_error_parse)?;

            reader.files.iter().for_each(|file| {
                objects.push(Obj {
                    name: file.name().to_string(),
                    obj_type: match file.is_directory() {
                        true => String::from("Папка"),
                        false => String::from("Файл"),
                    },
                    size: file.size().to_string(),
                    path: String::from("/"),
                    for_delete: false,
                })
            })
        }

        "zip" => {
            // list_zip_sidecar(file_name, &params.pswd, &mut objects, win).unwrap();
            if let Ok(password) = read_zip(&mut file, &mut objects, &mut comment) {
                has_password = password;
            } else {
                objects.clear();

                let volsize = std::fs::File::open(file_name)
                    .unwrap()
                    .seek(SeekFrom::End(0))
                    .unwrap();
                let file = utils::split_file_reader::SplitFile::open(file_name, volsize)
                    .expect("error opening file - read");

                let reader = BufReader::new(file);
                let mut archive = ZipArchive::new(reader)?;
                comment = String::from_utf8_lossy(archive.comment()).to_string();
                println!("{:?}", comment);
                for i in 0..archive.len() {
                    let file = if !(*params.pswd).is_empty() {
                        archive.by_index_decrypt(i, params.pswd.as_bytes())?
                    } else {
                        archive.by_index(i)?
                    };

                    let o_type = match file.is_dir() {
                        true => String::from("Папка"),
                        false => String::from("Файл"),
                    };

                    let path_str = decode_string(file.name_raw());

                    objects.push(Obj {
                        name: path_str,
                        obj_type: o_type,
                        size: file.size().to_string(),
                        path: String::from("/"),
                        for_delete: false,
                    })
                }
            }
        }

        "bin" => {
            use crate::utils::iso_fn;
            iso_fn::bin_lookup(file_name, &mut objects, win, &params.pswd);
        }

        "arzip" => {
            read_zip(&mut file, &mut objects, &mut comment)?;
        }

        "tar" => {
            let file = File::open(file_name).expect("Не удалось открыть файл");
            let mut tar = TarArchive::new(file);
            utils::read_tar(&mut tar, &mut objects)?;
        }

        "gz" => {
            let file = File::open(file_name).expect("Не удалось открыть файл");
            let mut tar = TarArchive::new(GzDecoder::new(file));
            utils::read_tar(&mut tar, &mut objects)?;
        }

        "rar" => {
            read_rar(&mut objects, &params.path, &params.pswd, &mut has_password)?;
        }
        _ => {
            return Err(CommandError::UnsupportedArchiveError.into());
        }
    }
    Ok(ArchiveContent {
        objects,
        comment,
        has_password,
    })
    
}

#[command]
pub fn what_inside(params: &str, window: Window) -> Result<CommandResponse, String> {
    let mut params: ArchParams =
        serde_json::from_str(params).map_err(CommandError::ParamsDeserializationError)?;
    let content: ArchiveContent;
    let file_name = Path::new(&*params.path);
    let file_extension = file_name.extension().and_then(OsStr::to_str);

    // Debug purpose only:
    println!("What Inside Params: {:#?}", &params);
    println!("File extension: {:?}", file_extension);

    match file_extension {
        Some("arz") => {
            if params.pswd.is_empty() {
                return Err(CommandError::WrongPasswordError.to_string());
            }

            let pass_hash = bcrypt::hash_with(
                BcryptSetup {
                    variant: Some(BcryptVariant::V2y),
                    salt: Some("arzip"),
                    ..Default::default()
                },
                params.pswd.to_string().as_bytes(),
            )
            .map_err(CommandError::BcryptPasswordHashError)?;

            let file_setup = encrypter::ep::DecArg {
                password: pass_hash,
                dest: params.path.clone().replace(".enc.arz", ""),
                dir: false,
                source: params.path.clone(),
            };

            let args = Args {
                action: Action::Dec(file_setup),
            };

            params.path.clone_from(&params.path.replace(".enc.arz", ""));
            let rm_tmp = params.path.clone();

            arenc(args).map_err(|_| CommandError::WrongPasswordError)?;
            content = get_content(params, &window).unwrap();

            if fs::remove_file(rm_tmp).is_err() {
                return Err(CommandError::RemoveTempFileError.to_string());
            }
        }
        Some("001") => {
            let file_name = Path::new(&params.path);

            let file_extension = match FileFormat::from_file(file_name) {
                Ok(ex) => ex.extension().to_string(),
                Err(_) => file_name
                    .extension()
                    .and_then(OsStr::to_str)
                    .unwrap()
                    .to_lowercase(),
            };
            let mut params = params.clone();
            if file_extension.contains("7z") {
                // Make 1 tmp file from several volumes
                let volsize = std::fs::File::open(file_name)
                    .unwrap()
                    .seek(SeekFrom::End(0))
                    .unwrap();
                let file = utils::split_file_reader::SplitFile::open(file_name, volsize)
                    .expect("error opening file - read");
                let tmp_path = get_config_path_for("tmp").join("tmp.7z");
                fs::create_dir_all(get_config_path_for("tmp")).unwrap();
                let mut tmp_file = fs::File::create(&tmp_path).unwrap();
                let mut reader = BufReader::new(file);
                let mut cont = Vec::<u8>::new();
                reader.read_to_end(&mut cont).unwrap();
                tmp_file.write_all(&cont).unwrap();
                tmp_file.flush().unwrap();

                params.path = tmp_path.as_path().to_str().unwrap().to_string();
            }
            match get_content(params, &window) {
                Ok(data) => {
                    content = data;
                }
                Err(error) => {
                    println!("Get content error: {:#?}", error);
                    let message = error.to_string();
                    let zip_compression_error =
                        "unsupported Zip archive: Compression method not supported";
                    let zip_password_error =
                        "unsupported Zip archive: Password required to decrypt file";
                    let rar_compression_error = "Can't read RAR archive block";
                    let rar_password_error = "Password for encrypted archive not specified";
    
                    let _ = window.emit("zip-ended", ZipFinished { zip_id: 0 });
    
                    if error.is::<ZipError>() {
                        if message == zip_compression_error {
                            return Err(CommandError::UnsupportedArchiveError.to_string());
                        }
    
                        if message == zip_password_error {
                            return Err(CommandError::WrongPasswordError.to_string());
                        }
                    } else if message == rar_compression_error {
                        return Err(CommandError::UnsupportedArchiveError.to_string());
                    } else if message == rar_password_error {
                        return Err(CommandError::WrongPasswordError.to_string());
                    }
    
                    return Err(error.to_string());
                }
            }
        }
        None => {
            let _ = window.emit("zip-ended", ZipFinished { zip_id: 0 });
            return Err(CommandError::EmptyFileError.to_string());
        }
        _ => match get_content(params, &window) {
            Ok(data) => {
                content = data;
            }
            Err(error) => {
                println!("Get content error: {:#?}", error);
                let message = error.to_string();
                let zip_compression_error =
                    "unsupported Zip archive: Compression method not supported";
                let zip_password_error =
                    "unsupported Zip archive: Password required to decrypt file";
                let rar_compression_error = "Can't read RAR archive block";
                let rar_password_error = "Password for encrypted archive not specified";
                let file_header_damage = "File header damaged";

                let _ = window.emit("zip-ended", ZipFinished { zip_id: 0 });

                if error.is::<ZipError>() {
                    if message == zip_compression_error {
                        return Err(CommandError::UnsupportedArchiveError.to_string());
                    }

                    if message == zip_password_error {
                        return Err(CommandError::WrongPasswordError.to_string());
                    }
                } else if message == rar_compression_error {
                    return Err(CommandError::UnsupportedArchiveError.to_string());
                } else if message == rar_password_error {
                    return Err(CommandError::WrongPasswordError.to_string());
                } else if message == file_header_damage {
                    return Err(CommandError::WrongPasswordError.to_string());
                }

                return Err(error.to_string());
            }
        },
    }

    //@fix all serialization issues,we do not need to manually serialize and deserialize data
    let data = serde_json::to_string(&content).unwrap();

    Ok(CommandResponse::with_data(&data))
}

fn read_rar(
    objects: &mut Vec<Obj>,
    path: &str,
    pswd: &str,
    has_password: &mut Option<bool>,
) -> anyhow::Result<()> {
    let archive = if pswd.is_empty() {
        unrar::Archive::new(path)
    } else {
        unrar::Archive::with_password(path, pswd)
    };

    let archive = archive.open_for_listing()?;

    for file in archive {
        let file = file?;
        if !has_password.unwrap_or(false) && file.is_encrypted() {
            *has_password = Some(true);
        }
        objects.push(Obj {
            name: file.filename.to_str().unwrap().to_string(),
            obj_type: String::from("Файл"),
            size: file.unpacked_size.to_string(),
            path: String::from("/"),
            for_delete: false,
        });
    }

    Ok(())
}

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "snake_case")]
pub struct UnpackParams {
    pub path: String,
    pub target: String,
    pub pswd: String,
    pub needCreateFolder: bool,
}
async fn matching(params: UnpackParams, window: &Window, state: Option<tauri::State<'_, AppState>>) -> Result<CommandResponse, CommandError> {
    let file_name = Path::new(&*params.path);

    let file_extension =
        match FileFormat::from_reader(&File::open(file_name).map_err(CommandError::OpenFileError)?)
        {
            Ok(ex) => ex.extension().to_string(),
            Err(_) => file_name
                .extension()
                .and_then(OsStr::to_str)
                .unwrap()
                .to_lowercase(),
        };

    match file_extension.as_str() {
        "bin" => {
            make_log("matching in unpack", "bin");
            fs::create_dir_all(Path::new(&params.target)).unwrap();
            let _ = iso_fn::bin_unpack(&params.path, &params.target, window.clone(), &params.pswd)?;

            Ok(CommandResponse::new("zip volumes"))
        }
        // "elf" => {
        //     let mut buffer = vec![];
        //     {
        //         let file = File::open(file_name).map_err(CommandError::OpenFileError)?;
        //         let mut real_size = file.metadata().map(|m| m.len()).unwrap_or(0);
        //         let mut reader = BufReader::new(file);

        //         parse_archive_in_sfx(&mut reader, &mut real_size, &mut buffer).unwrap();
        //     }

        //     let _ = window.emit("zip-pre", ZipPrepare { unpack: true });
        //     let _ = window.emit(
        //         "zip-started",
        //         ZipStarted {
        //             zip_id: 0,
        //             show_files_count: Some(false),
        //             files_size: Path::new(&params.path).metadata().unwrap().len() as u128,
        //             files_count: 0,
        //         },
        //     );

        //     let archive_reader = Cursor::new(buffer);
        //     let mut progress_reader = ProgressReader::new(Some(window));
        //     progress_reader.change_reader(archive_reader);

        //     sevenz_rust::decompress(progress_reader, params.target).unwrap();

        //     Ok(CommandResponse::new("7z"))
        // }
        "exe" => {
            // todo move the zip-prepare into the zip-started
            make_log("matching in unpack", "exe");
            let _ = window.emit("zip-pre", ZipPrepare { unpack: true });

            let _ = window.emit(
                "zip-started",
                ZipStarted {
                    zip_id: 0,
                    show_files_count: Some(false),
                    files_size: Path::new(&params.path).metadata().unwrap().len() as u128,
                    files_count: 0,
                },
            );

            if unpack_sfx_exe_7z(file_name, &params.target, &params.pswd, window).is_ok() {
                return Ok(CommandResponse::new("7z"));
            };

            if unpack_sfx_exe_zip(file_name, params.target.clone(), &params.pswd, window, state)
                .await
                .is_ok()
            {
                return Ok(CommandResponse::new("zip"));
            }

            if unpack_sfx_exe_our(file_name, &params.target, &params.pswd, window).is_ok() {
                return Ok(CommandResponse::new("7z"));
            };

            if unrar_all_progress(params.path, params.target, &params.pswd, window).is_ok() {
                return Ok(CommandResponse::new("rar"));
            }

            Err(CommandError::UnexpectedError)
        }
        "iso" => {
            make_log("matching in unpack", "iso");
            fs::create_dir_all(Path::new(&params.target)).unwrap();
            let _ = iso_fn::iso_unpack(&params.path, &params.target, window.clone());

            Ok(CommandResponse::new("iso"))
        }
        "part" => {
            let volsize = std::fs::File::open(file_name)
                .unwrap()
                .seek(SeekFrom::End(0))
                .unwrap();
            // println!("volsize: {}", volsize);
            make_log("matching in unpack", "part");
            let file = utils::split_file_reader::SplitFile::open(file_name, volsize)
                .expect("error opening file - read");
            let reader = BufReader::new(file);

            unzip_all_helper(reader, params.target, &params.pswd, window, Some(file_name), state).await?;

            Ok(CommandResponse::new("part"))
        }
        "arj" => {
            make_log("matching in unpack", "arj");
            unpack_arj(&params.path, &params.target, window)?;

            Ok(CommandResponse::new("arj"))
        }
        "deb" => {
            make_log("matching in unpack", "deb");
            unpack_deb(&params.path, &params.target, window)?;
            Ok(CommandResponse::new("deb"))
        }
        "zip" => {
            let volsize = std::fs::File::open(file_name)
                .unwrap()
                .seek(SeekFrom::End(0))
                .unwrap();

            make_log("matching in unpack", "zip");
            if let Ok(split_file) = utils::split_file_reader::SplitFile::open(file_name, volsize) {
                unzip_all_helper(
                    split_file,
                    params.target,
                    &params.pswd,
                    window,
                    Some(file_name),
                    state
                )
                .await?;
            } else {
                unzip_all_helper(
                    File::open(file_name).map_err(CommandError::OpenFileError)?,
                    params.target,
                    &params.pswd,
                    window,
                    Some(file_name),
                    state
                )
                .await?;
            }

            Ok(CommandResponse::new("zip"))
        }
        "arzip" => {
            make_log("matching in unpack", "arz");
            let reader = File::open(file_name).expect("Не удалось открыть файл");
            unzip_all_helper(reader, params.target, &params.pswd, window, None, state).await?;

            Ok(CommandResponse::new("arzip"))
        }
        "7z" => {
            //todo: actually calculate the size of the arhive IF POSSIBLE
            let _ = window.emit(
                "zip-started",
                ZipStarted {
                    zip_id: 0,
                    show_files_count: Some(false),
                    files_size: Path::new(&params.path).metadata().unwrap().len() as u128,
                    files_count: 0,
                },
            );

            make_log("matching in unpack", "7z");

            if params.pswd.is_empty() {
                decompress_file_progress(params.path, params.target, window)
                    .map_err(sevenz_error_parse)?
            } else {
                decompress_file_with_password_progress(
                    params.path,
                    params.target,
                    Password::from(&*params.pswd),
                    window,
                )
                .map_err(sevenz_error_parse)?
            }

            Ok(CommandResponse::new("7z"))
        }
        "rar" => {
            let _ = window.emit(
                "zip-started",
                ZipStarted {
                    zip_id: 0,
                    show_files_count: Some(false),
                    files_size: Path::new(&params.path).metadata().unwrap().len() as u128,
                    files_count: 0,
                },
            );
            make_log("matching in unpack", "rar");
            unrar_all_progress(params.path, params.target, &params.pswd, window)?;

            Ok(CommandResponse::new("rar"))
        }
        "gz" => {
            let _ = window.emit(
                "zip-started",
                ZipStarted {
                    zip_id: 0,
                    show_files_count: Some(false),
                    files_size: Path::new(&params.path).metadata().unwrap().len() as u128,
                    files_count: 0,
                },
            );

            make_log("matching in unpack", "gz");
            let tar_gz = File::open(&*params.path).map_err(CommandError::OpenFileError)?;
            let mut reader = ProgressReader::new(Some(window));
            reader.change_reader(tar_gz);
            let tar = GzDecoder::new(reader);
            let mut archive = TarArchive::new(tar);

            archive
                .unpack(&*params.target)
                .map_err(CommandError::UnpackFileError)?;

            Ok(CommandResponse::new("gz"))
        }
        "tar" => {
            let _ = window.emit(
                "zip-started",
                ZipStarted {
                    zip_id: 0,
                    show_files_count: Some(false),
                    files_size: Path::new(&params.path).metadata().unwrap().len() as u128,
                    files_count: 0,
                },
            );
            make_log("matching in unpack", "tar");
            let tar_gz = File::open(&*params.path).map_err(CommandError::OpenFileError)?;
            let mut reader = ProgressReader::new(Some(window));
            reader.change_reader(tar_gz);
            //let tar = GzDecoder::new(reader);
            let file = File::open(file_name).expect("Не удалось открыть файл");
            let mut archive = TarArchive::new(file);

            archive
                .unpack(&*params.target)
                .map_err(CommandError::UnpackFileError)?;

            Ok(CommandResponse::new("tar"))
        }
        "cab" => {
            let _ = window.emit(
                "zip-started",
                ZipStarted {
                    zip_id: 0,
                    show_files_count: None,
                    files_size: Path::new(&params.path).metadata().unwrap().len() as u128,
                    files_count: 0,
                },
            );
            make_log("matching in unpack", "cab");
            let path = Path::new(&params.path);
            if let Err(e) = open_cab(path, &params.target, window) {
                //for debug purposes, as we cant return an error message to the front end yet
                eprintln!("unpack_cab: {:?}", e);
                return Err(CommandError::UnexpectedError);
            };

            Ok(CommandResponse::new("cab"))
        }

        _ => {
            make_log("matching in unpack", "_");

            Err(CommandError::UnexpectedExtensionError)
        },
    }
}

#[command]
pub async fn unpack_file(state: tauri::State<'_, AppState>, params: &str, window: Window) -> Result<CommandResponse, CommandError> {
    //todo: change to enums

    let mut params: UnpackParams =
        serde_json::from_str(params).map_err(CommandError::ParamsDeserializationError)?;

    let path = Path::new(&params.path);
    let stem = path.file_stem().unwrap();

    if params.target.is_empty() {
        // if target is empty, just create a folder with the same name as the archive in the same directory
        let mut parent = PathBuf::from(path);
        parent.set_extension("content");
        params.target = parent.to_str().unwrap().to_string();
    } else {
        if params.needCreateFolder {
            params.target = Path::new(&params.target)
                .join(stem)
                .to_str()
                .unwrap()
                .to_string();
        }
    }

    let dest = params.target.clone();
    println!("Debug: {:#?}", &params);

    let file_name = Path::new(&*params.path);
    let file_extension = file_name.extension().and_then(OsStr::to_str);
    let mut is_arz = String::from("");

    let res = match file_extension {
        Some("arz") => {
            if params.pswd.is_empty() {
                return Err(CommandError::EmptyPasswordError);
            }

            let pass_hash = hash_with(
                BcryptSetup {
                    variant: Some(BcryptVariant::V2y),
                    salt: Some("arzip"),
                    ..Default::default()
                },
                params.pswd.to_string().as_bytes(),
            )
            .map_err(CommandError::BcryptPasswordHashError)?;

            let file_setup = DecArg {
                password: pass_hash,
                dest: params.path.clone().replace(".enc.arz", ""),
                dir: false,
                source: params.path.clone(),
            };

            let args = Args {
                action: Action::Dec(file_setup),
            };

            params.path = params.path.clone().replace(".enc.arz", "");
            is_arz = params.path.clone();

            //@todo just use a cursor i do not need a file for the love of god
            arenc(args).map_err(|_| CommandError::WrongPasswordError)?;

            let file = File::open(&params.path).map_err(CommandError::OpenFileError)?;
            let file_name = Path::new(&params.path);

            unzip_all_helper(
                file,
                params.target.clone(),
                &params.pswd,
                &window,
                Some(file_name),
                Some(state.clone())
            )
            .await?;

            Ok(CommandResponse::new("arz"))
        }
        Some("001") => {
            let file_name = Path::new(&params.path);

            let file_extension = match FileFormat::from_file(file_name) {
                Ok(ex) => ex.extension().to_string(),
                Err(_) => file_name
                    .extension()
                    .and_then(OsStr::to_str)
                    .unwrap()
                    .to_lowercase(),
            };
            window.emit("unpack-new", params.path.clone()).unwrap();
            let _ = window.set_focus();
            let _ = window.show();
            let mut params = params.clone();
            if file_extension.contains("7z") {
                let tmp_path = get_config_path_for("tmp").join("tmp.7z");
                params.path = tmp_path.as_path().to_str().unwrap().to_string();
            }
            let res = matching(params.clone(), &window, Some(state.clone())).await;
            if res.is_ok() {
                let tmp_path = get_config_path_for("tmp");

                if tmp_path.exists() {
                    fs::remove_dir_all(tmp_path).unwrap();
                }
            } else {
                make_log("unpack 001 7z case", "res error after matching");
                let volsize = std::fs::File::open(file_name)
                    .unwrap()
                    .seek(SeekFrom::End(0))
                    .unwrap();
                let file = utils::split_file_reader::SplitFile::open(file_name, volsize)
                    .expect("error opening file - read");
                let tmp_path = get_config_path_for("tmp").join("tmp.7z");
                fs::create_dir_all(get_config_path_for("tmp")).unwrap();
                let mut tmp_file = fs::File::create(&tmp_path).unwrap();
                let mut reader = BufReader::new(file);
                let mut cont = Vec::<u8>::new();
                reader.read_to_end(&mut cont).unwrap();
                tmp_file.write_all(&cont).unwrap();
                tmp_file.flush().unwrap();
                match matching(params, &window, Some(state.clone())).await {
                    Ok(_) => {
                        make_log("unpack 001 7z case", "second atampt success");
                        let dest = Path::new(&dest);

                        if dest.is_dir() {
                            let _ = open::that_detached(dest);
                        } else {
                            let _ = open::that_detached(dest.parent().unwrap());
                        };
                        fs::remove_dir_all(get_config_path_for("tmp")).unwrap();
                        exit(0x0);
                    },
                    Err(e) => make_log("unpack 001 7z case", &format!("second atampt error with {:?}", e)),
                }
            }
            // fs::remove_dir_all(get_config_path_for("tmp")).unwrap();

            res
        },
        Some(_) => matching(params, &window, Some(state.clone())).await,
        None => Err(CommandError::FileNameExtensionError),
    };

    println!("extracted with response: {:#?}", res);

    let _ = window.emit("zip-ended", ZipFinished { zip_id: 0 });

    if !is_arz.is_empty() {
        fs::remove_file(is_arz).unwrap();
    }

    if res.is_ok() {
        let dest = Path::new(&dest);

        if dest.is_dir() {
            let _ = open::that_detached(dest);
        } else {
            let _ = open::that_detached(dest.parent().unwrap());
        };
    } else if let Err(e) = res {
        let _ = fs::remove_dir(dest);

        return match e {
            CommandError::UnexpectedErrorWithMessage(msg) => {
                println!("Error message? {}", msg);
                if msg.contains("Password") {
                    return Err(CommandError::EmptyPasswordError);
                };
                return Err(CommandError::WrongPasswordError);
            }
            _ => Err(e),
        };
    }

    let tmp_files = get_config_path_for("tmp_look");
    if tmp_files.exists() { fs::remove_dir_all(tmp_files).unwrap(); }
    res
}

#[inline(always)]
pub async fn unzip_all_helper<R>(
    reader: R,
    target_path: String,
    password: &str,
    window: &Window,
    file_path: Option<&Path>,
    state: Option<tauri::State<'_, AppState>>
) -> Result<i32, CommandError>
where
    R: Read + Seek,
{
    extract_to(reader, target_path, password, window, file_path, state)
        .await
        .map_err(|e| CommandError::UnexpectedErrorWithMessage(e.to_string()))
}

pub fn unrar_all_progress(
    path_to_file: String,
    outpath: String,
    password: &str,
    window: &Window,
) -> Result<(), CommandError> {
    let mut bytes_read = 0;

    let archive = if !password.is_empty() {
        UnrarArchive::with_password(&path_to_file, &password)
    } else {
        UnrarArchive::new(&path_to_file)
    };
    let mut archive = archive.open_for_processing().map_err(unrar_error_parse)?;

    while let Some(header) = archive.read_header().map_err(unrar_error_parse)? {
        archive = if header.entry().is_file() {
            bytes_read += header.entry().unpacked_size;
            let x = header
                .extract_with_base(&outpath)
                .map_err(unrar_error_parse)?;

            let _ = window.emit(
                "zip-progress",
                ZipProgress {
                    files_written: 0,
                    bytes_written: bytes_read as u128,
                    zip_id: 0,
                },
            );

            x
        } else {
            header.skip().map_err(unrar_error_parse)?
        };
    }

    Ok(())
}

#[command]
pub fn unrar_all(path_to_file: String, outpath: String, password: &str) -> CLIResponse {
    let archive = if !password.is_empty() {
        UnrarArchive::with_password(&path_to_file, &password)
    } else {
        UnrarArchive::new(&path_to_file)
    };
    let mut archive = archive.open_for_processing().unwrap();

    while let Some(header) = archive.read_header().unwrap() {
        archive = if header.entry().is_file() {
            header
                .extract_with_base(&outpath)
                .map_err(unrar_error_parse)
                .unwrap()
        } else {
            header.skip().map_err(unrar_error_parse).unwrap()
        };
    }

    CLIResponse::from("unrar_all")
}

#[command]
pub async fn unzip_all(
    state: tauri::State<'_, AppState>,
    path_to_file: String,
    target_path: String,
    password: &str,
    window: Window,
) -> Result<CLIResponse, CommandError> {
    let reader = File::open(path_to_file).expect("Не удалось открыть файл");

    extract_to(reader, target_path, password, &window, None, Some(state))
        .await
        .map_err(|e| CommandError::UnexpectedErrorWithMessage(e.to_string()))?;

    Ok(CLIResponse::from("unzip_all"))
}

mod tests {

    #[test]
    fn deb_unpack_release() {
        use super::*;
        use std::os::unix::fs::MetadataExt;

        let src = "./target/release/bundle/deb/ar-zip_1.7.0_amd64.deb";
        let outpath = "./tests/data/out_release/";
        let control_path = "./tests/data/out_release/control";
        let md5sum_path = "./tests/data/out_release/md5sums";

        fs::create_dir_all(outpath).unwrap();

        {
            let file = File::open(src)
                .map_err(CommandError::OpenFileError)
                .unwrap();
            let file = BufReader::new(file);

            let mut pkg = debpkg::DebPkg::parse(file).unwrap();
            let mut control_tar = pkg.control().unwrap();
            let _ = fs::create_dir_all(outpath);
            control_tar.unpack(outpath).unwrap();

            assert!(fs::metadata(control_path).unwrap().size() > 0);
            assert!(fs::metadata(md5sum_path).unwrap().size() > 0);
        }
        {
            let file = File::open(src)
                .map_err(CommandError::OpenFileError)
                .unwrap();
            let file = BufReader::new(file);
            let mut pkg = debpkg::DebPkg::parse(file).unwrap();
            let mut data_tar = pkg.data().unwrap();
            let _ = fs::create_dir_all(outpath);
            data_tar.unpack(outpath).unwrap();
        }

        fs::remove_dir_all("./tests/data/out_release").unwrap();
    }
}
