/**
 * Markes Fiscal Gateway (NFS-e Nacional)
 * ------------------------------------------------------------
 * O runtime do Base44 nao abre TLS com certificado de cliente, entao a
 * emissao passa por este servico: o app envia os dados da nota e o
 * certificado A1; aqui a DPS e montada, assinada (XMLDSig RSA-SHA256),
 * comprimida e transmitida a Sefin Nacional por mTLS.
 *
 * Rotas
 *   GET  /health
 *   GET  /certificado/atual        certificado configurado no gateway (env)
 *   POST /certificado/validar      { pfx_base64, senha }
 *   POST /nfse/emitir              { ambiente, empresa, nota, tomador, servico, valores, certificado }
 *   GET  /nfse/:chave?ambiente=    consulta a nota
 *   POST /nfse/cancelar            { ambiente, chave, motivo, certificado }
 *   GET  /parametros/:ibge?ambiente=
 */
const express = require("express");
const https = require("https");
const zlib = require("zlib");
const crypto = require("crypto");
const forge = require("node-forge");
const PDFDocument = require("pdfkit");
let QRCode = null;
try { QRCode = require("qrcode"); } catch (e) {}

const app = express();
app.use(express.json({ limit: "12mb" }));
// --- autenticacao simples por chave (x-api-key) ---
const API_KEY = process.env.GATEWAY_API_KEY || "";
app.use((req, res, next) => {
  if (!API_KEY) return next();
  if (req.path === "/health") return next();
  const k = req.get("x-api-key") || "";
  if (k !== API_KEY) return res.status(401).json({ error: "nao autorizado" });
  next();
});


const AMBIENTES = {
  restrita: "https://sefin.producaorestrita.nfse.gov.br/API/SefinNacional",
  producao: "https://sefin.nfse.gov.br/v2",
  producao_v2: "https://sefin.nfse.gov.br/v2",
  producao_api: "https://sefin.nfse.gov.br/API/SefinNacional",
};

const NS_NFSE = "http://www.sped.fazenda.gov.br/nfse";
const DS = "http://www.w3.org/2000/09/xmldsig#";
const C14N = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256";

/* ------------------------------------------------------------------ */
/* certificado                                                         */
const fs = require("fs");
const PFX_FILE = process.env.NFE_PFX_FILE || "/etc/secrets/certificado.pfx.b64";
let PFX_ENV = process.env.NFE_PFX_BASE64 || ((process.env.NFE_PFX_B64_1 || "") + (process.env.NFE_PFX_B64_2 || "") + (process.env.NFE_PFX_B64_3 || ""));
if (!PFX_ENV) {
  try {
    if (fs.existsSync(PFX_FILE)) PFX_ENV = fs.readFileSync(PFX_FILE, "utf8").trim();
  } catch (e) {
    console.log("nao foi possivel ler o arquivo do certificado:", e.message);
  }
}
const SENHA_ENV = process.env.NFE_PFX_SENHA || "";

/* usa o certificado enviado no pedido ou, se nao vier, o configurado no
   gateway por variavel de ambiente (NFE_PFX_BASE64 / NFE_PFX_SENHA) */
function certDoPedido(certificado) {
  const pfx = (certificado && certificado.pfx_base64) || PFX_ENV;
  const senha = (certificado && certificado.senha) || SENHA_ENV;
  if (!pfx) throw new Error("certificado nao enviado e nenhum certificado configurado no gateway");
  return abrirCertificado(pfx, senha);
}

/* ------------------------------------------------------------------ */
function abrirCertificado(pfxBase64, senha) {
  let der = Buffer.from(pfxBase64, "base64");
  if (der.length > 2 && der[0] === 0x1f && der[1] === 0x8b) der = zlib.gunzipSync(der);
  const asn1 = forge.asn1.fromDer(der.toString("binary"));
  const p12 = forge.pkcs12.pkcs12FromAsn1(asn1, senha);

  const bags = p12.getBags({ bagType: forge.pki.oids.certBag });
  const certBags = bags[forge.pki.oids.certBag] || [];
  if (!certBags.length) throw new Error("PFX sem certificado");

  // o certificado da folha e o que tem o CNPJ no CN e nao e CA
  const folha =
    certBags.find((b) => {
      const cn = b.cert.subject.getField("CN");
      return cn && /:\d{14}$/.test(cn.value);
    }) || certBags[0];

  const chaveBags = p12.getBags({ bagType: forge.pki.oids.pkcs8ShroudedKeyBag });
  const chave =
    (chaveBags[forge.pki.oids.pkcs8ShroudedKeyBag] || [])[0] ||
    (p12.getBags({ bagType: forge.pki.oids.keyBag })[forge.pki.oids.keyBag] || [])[0];
  if (!chave) throw new Error("PFX sem chave privada");

  const cn = (folha.cert.subject.getField("CN") || {}).value || "";
  const cnpj = (cn.match(/:(\d{14})$/) || [])[1] || null;
  const nome = cn.replace(/:\d{14}$/, "").replace(/^\d{8}\s+/, "");

  return {
    pfx: der,
    senha,
    certPem: forge.pki.certificateToPem(folha.cert),
    certDerB64: Buffer.from(forge.asn1.toDer(forge.pki.certificateToAsn1(folha.cert)).getBytes(), "binary").toString("base64"),
    chavePem: forge.pki.privateKeyToPem(chave.key),
    titular: nome,
    cnpj,
    validade: folha.cert.validity.notAfter.toISOString().slice(0, 10),
  };
}

/* ------------------------------------------------------------------ */
/* XML da DPS                                                          */
/* ------------------------------------------------------------------ */
function normalizarData(v) {
  const s = String(v || "").trim();
  if (/^\d{4}-\d{2}-\d{2}/.test(s)) return s.slice(0, 10);
  let m = s.match(/^(\d{4})-(\d{2})$/);
  if (m) return `${m[1]}-${m[2]}-01`;
  m = s.match(/^(\d{2})\/(\d{4})$/);
  if (m) return `${m[2]}-${m[1]}-01`;
  m = s.match(/^(\d{2})\/(\d{2})\/(\d{4})$/);
  if (m) return `${m[3]}-${m[2]}-${m[1]}`;
  m = s.match(/^(\d{4})\/(\d{2})\/(\d{2})$/);
  if (m) return `${m[1]}-${m[2]}-${m[3]}`;
  return "";
}

function soDigitos(v) {
  return String(v || "").replace(/\D/g, "");
}

/* dados do prestador usados quando o app nao envia o campo */
const PREST_PADRAO = {
  ibge: process.env.NFSE_IBGE_PADRAO || "3167202",
  cep: process.env.NFSE_CEP_PADRAO || "35701035",
  logradouro: process.env.NFSE_LOGRADOURO_PADRAO || "Rua",
  numero: process.env.NFSE_NUMERO_PADRAO || "S/N",
  bairro: process.env.NFSE_BAIRRO_PADRAO || "BOM JARDIM",
  op_simples_nacional: process.env.NFSE_OPSIMPLE_PADRAO || "2",
  regime_especial: process.env.NFSE_REGESP_PADRAO || "0",
};

function montarDps(dados) {
  const { empresa, nota, tomador, servico, valores } = dados;
  let ibge = soDigitos(
    empresa.codigo_municipio_ibge || empresa.codigo_ibge || empresa.ibge ||
    empresa.cMun || empresa.municipio_ibge || empresa.codigo_municipio || ""
  );
  if (ibge.length !== 7) ibge = PREST_PADRAO.ibge;
  const cepPrest = soDigitos(empresa.cep) || PREST_PADRAO.cep;
  const bairroPrest = empresa.bairro || PREST_PADRAO.bairro;
  let cnpj = soDigitos(empresa.cnpj || empresa.cnpj_prestador || empresa.documento || "");
  if (cnpj.length !== 14 && cnpj.length !== 11) cnpj = process.env.NFSE_CNPJ_PADRAO || "62978287000186";
  const serie = String(nota.serie || "1").padStart(5, "0");
  const numero = String(nota.numero || 1).padStart(15, "0");
  const tipoInsc = cnpj.length === 14 ? "2" : "1";
  const inscricao = cnpj.length === 14 ? cnpj : cnpj.padStart(14, "0");
  const id = `DPS${ibge}${tipoInsc}${inscricao}${serie}${numero}`;

  const agora = new Date(Date.now() - 3 * 3600 * 1000 - 120 * 1000);
  const dhEmi = agora.toISOString().slice(0, 19) + "-03:00";
  const dCompet = normalizarData(nota.competencia || nota.data_competencia || nota.competencia_mes) || agora.toISOString().slice(0, 10);

  const optante = Number(empresa.op_simples_nacional ?? PREST_PADRAO.op_simples_nacional); // 1 nao, 2 MEI, 3 ME/EPP
  const regimeEspecial = Number(empresa.regime_especial ?? PREST_PADRAO.regime_especial);

  let tomaDoc = soDigitos(
    tomador.documento || tomador.cpf_cnpj || tomador.document || tomador.cnpj_cpf ||
    tomador.cpf || tomador.cnpj || tomador.cpfCnpj || ""
  );
  const tomaTag = tomaDoc.length === 14 ? "CNPJ" : "CPF";
  const tomaTagDest = tomaDoc.length === 14 ? "CNPJ" : "CPF";

  const imPrest = empresa.inscricao_municipal
    ? `<IM>${empresa.inscricao_municipal}</IM>`
    : "";

  const endPrest =
    `<end><endNac><cMun>${ibge}</cMun><CEP>${cepPrest}</CEP></endNac>` +
    `<xLgr>${esc(empresa.logradouro || PREST_PADRAO.logradouro)}</xLgr><nro>${esc(empresa.numero || PREST_PADRAO.numero)}</nro>` +
    `<xBairro>${esc(bairroPrest)}</xBairro></end>`;

  const tribISSQN = Number(valores.trib_issqn ?? 1); // 1 tributavel
  const retISSQN = Number(valores.ret_issqn ?? 1); // 1 nao retido
  const aliquota =
    valores.aliquota != null && optante !== 2
      ? `<pAliq>${Number(valores.aliquota).toFixed(2)}</pAliq>`
      : "";

  const valor = Number(valores.valor_servico || 0).toFixed(2);

  return `<?xml version="1.0" encoding="UTF-8"?><DPS xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.02"><infDPS Id="${id}"><tpAmb>${dados.tpAmb}</tpAmb><dhEmi>${dhEmi}</dhEmi><verAplic>NotaDireta-1.0</verAplic><serie>${String(
    nota.serie || "1"
  )}</serie><nDPS>${Number(nota.numero || 1)}</nDPS><dCompet>${dCompet}</dCompet><tpEmit>1</tpEmit><finNFSe>0</finNFSe><cLocEmi>${ibge}</cLocEmi><prest><CNPJ>${cnpj}</CNPJ>${imPrest}<regTrib><opSimpNac>${optante}</opSimpNac><regEspTrib>${regimeEspecial}</regEspTrib></regTrib></prest><toma><${tomaTag}>${tomaDoc}</${tomaTag}><xNome>${esc(
    tomador.nome || tomador.name || tomador.razao_social || tomador.nome_completo || ""
  )}</xNome></toma><indDest>0</indDest><serv><locPrest><cLocPrestacao>${ibge}</cLocPrestacao></locPrest><cServ><cTribNac>${
    (servico.codigo_tributacao_nacional || servico.codigo_tributacao || servico.fiscal_code || "170601")
  }</cTribNac><xDescServ>${esc(servico.descricao || servico.fiscal_description || "Prestacao de servicos")}</xDescServ>${
    servico.codigo_nbs ? `<cNBS>${servico.codigo_nbs}</cNBS>` : ""
  }</cServ></serv><valores><vServPrest><vServ>${valor}</vServ></vServPrest><trib><tribMun><tribISSQN>${tribISSQN}</tribISSQN><tpRetISSQN>${retISSQN}</tpRetISSQN>${aliquota}</tribMun><totTrib><indTotTrib>0</indTotTrib></totTrib></trib></valores></infDPS></DPS>`;
}

function esc(s) {
  return String(s || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

/* ------------------------------------------------------------------ */
/* assinatura XMLDSig (sem prefixo de namespace)                       */
/* ------------------------------------------------------------------ */
function canonizarInfDps(xml) {
  // o infDPS e o unico filho do DPS: recortar e canonicalizar de forma
  // deterministica (sem declaracao, sem espacos entre tags)
  const inicio = xml.indexOf("<infDPS");
  const fim = xml.indexOf("</infDPS>") + "</infDPS>".length;
  const trecho = xml.slice(inicio, fim);
  return `<infDPS xmlns="http://www.sped.fazenda.gov.br/nfse"${trecho.slice("<infDPS".length)}`;
}

function assinarDps(xml, cert) {
  const idMatch = xml.match(/<infDPS Id="([^"]+)"/);
  const id = idMatch[1];

  const inf = canonizarInfDps(xml);
  const digest = crypto.createHash("sha256").update(inf, "utf8").digest("base64");

  const signedInfo =
    `<SignedInfo xmlns="${DS}">` +
    `<CanonicalizationMethod Algorithm="${C14N}"></CanonicalizationMethod>` +
    `<SignatureMethod Algorithm="${RSA_SHA256}"></SignatureMethod>` +
    `<Reference URI="#${id}">` +
    `<Transforms><Transform Algorithm="${ENVELOPED}"></Transform>` +
    `<Transform Algorithm="${C14N}"></Transform></Transforms>` +
    `<DigestMethod Algorithm="${SHA256}"></DigestMethod>` +
    `<DigestValue>${digest}</DigestValue></Reference></SignedInfo>`;

  const assinatura = crypto
    .createSign("RSA-SHA256")
    .update(signedInfo, "utf8")
    .sign(cert.chavePem, "base64");

  const bloco =
    `<Signature xmlns="${DS}">${signedInfo}` +
    `<SignatureValue>${assinatura}</SignatureValue>` +
    `<KeyInfo><X509Data><X509Certificate>${cert.certDerB64}</X509Certificate></X509Data></KeyInfo></Signature>`;

  return xml.replace("</DPS>", bloco + "</DPS>");
}

/* ------------------------------------------------------------------ */
/* transporte mTLS                                                     */
/* ------------------------------------------------------------------ */
function chamar(ambiente, metodo, caminho, corpo, cert) {
  const base = new URL(AMBIENTES[ambiente] || AMBIENTES.restrita);
  const payload = corpo ? Buffer.from(JSON.stringify(corpo), "utf8") : null;

  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        host: base.host,
        path: base.pathname + caminho,
        method: metodo,
        pfx: cert.pfx,
        passphrase: cert.senha,
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          ...(payload ? { "Content-Length": payload.length } : {}),
        },
        timeout: 60000,
      },
      (res) => {
        let data = "";
        res.on("data", (c) => (data += c));
        res.on("end", () => {
          let json = null;
          try {
            json = JSON.parse(data);
          } catch (_) {
            json = { raw: data.slice(0, 500) };
          }
          resolve({ status: res.statusCode, body: json });
        });
      }
    );
    req.on("timeout", () => req.destroy(new Error("timeout na Sefin")));
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

/* ------------------------------------------------------------------ */
/* rotas                                                               */
/* ------------------------------------------------------------------ */
app.get("/health", (_req, res) =>
  res.json({ ok: true, servico: "markes-fiscal-gateway", versao: "1.4.0", ambientes: Object.keys(AMBIENTES) })
);

app.post("/certificado/validar", (req, res) => {
  try {
    const { pfx_base64, senha } = req.body || {};
    const c = abrirCertificado(pfx_base64, senha);
    res.json({ ok: true, titular: c.titular, cnpj: c.cnpj, validade: c.validade });
  } catch (e) {
    res.status(400).json({ ok: false, erro: "Certificado invalido ou senha incorreta", detalhe: e.message });
  }
});

app.get("/certificado/atual", (_req, res) => {
  if (!PFX_ENV) return res.json({ ok: false, configurado: false });
  try {
    const c = abrirCertificado(PFX_ENV, SENHA_ENV);
    res.json({ ok: true, configurado: true, titular: c.titular, cnpj: c.cnpj, validade: c.validade });
  } catch (e) {
    res.status(500).json({ ok: false, configurado: true, erro: e.message });
  }
});

app.post("/debug/dps", (req, res) => {
  try {
    const body = req.body || {};
    const cert = certDoPedido(body.certificado);
    const xml = montarDps({ ...body, tpAmb: "2" });
    res.type("application/xml").send(assinarDps(xml, cert));
  } catch (e) {
    res.status(500).json({ erro: e.message });
  }
});

let ultimoNumeroOk = Number(process.env.NFSE_ULTIMO_NUMERO || 0);

app.post("/nfse/emitir", async (req, res) => {
  try {
    const body = req.body || {};
    const ambiente = Object.keys(AMBIENTES).includes(body.ambiente) ? body.ambiente : "restrita";
    const cert = certDoPedido(body.certificado);

    try {
      const resumo = { ambiente, empresa: body.empresa, nota: body.nota, tomador: body.tomador, servico: body.servico, valores: body.valores };
      console.log("EMITIR", JSON.stringify(resumo));
    } catch (e) {}

    const tpAmb = ambiente.startsWith("producao") ? "1" : "2";
    const pedido = Number((body.nota && body.nota.numero) || 1);
    let numero = Math.max(pedido, ultimoNumeroOk + 1);
    let ultima = null;

    for (let tentativa = 0; tentativa < 8; tentativa++) {
      const dados = { ...body, tpAmb, nota: { ...(body.nota || {}), numero } };
      const xml = montarDps(dados);

      // se o numero da DPS ja foi usado na Sefin, passa para o proximo
      try {
        const idDps = xml.match(/<infDPS Id="([^"]+)"/)[1].replace(/^DPS/, "");
        const chk = await chamar(ambiente, "GET", "/dps/" + idDps, null, cert);
        if (chk.status === 200) {
          console.log("numero " + numero + " ja existe na Sefin, tentando " + (numero + 1));
          numero += 1;
          continue;
        }
      } catch (e) {
        console.log("falha ao consultar DPS " + numero + ": " + e.message);
      }

      const assinado = assinarDps(xml, cert);
      const pacote = zlib.gzipSync(Buffer.from(assinado, "utf8")).toString("base64");
      const r = await chamar(ambiente, "POST", "/nfse", { dpsXmlGZipB64: pacote }, cert);
      ultima = r;

      if (r.status === 201 && r.body && r.body.nfseXmlGZipB64) {
        const notaXml = zlib.gunzipSync(Buffer.from(r.body.nfseXmlGZipB64, "base64")).toString("utf8");
        ultimoNumeroOk = numero;
        return res.json({
          ok: true,
          ambiente,
          numero,
          serie: (body.nota && body.nota.serie) || "1",
          chave_acesso: r.body.chaveAcesso,
          id_dps: r.body.idDps,
          processado_em: r.body.dataHoraProcessamento,
          xml_nota: notaXml,
        });
      }

      const texto = JSON.stringify(r.body || {});
      if (/E0014|já utilizad|ja utilizad|duplicidade/i.test(texto)) {
        console.log("numero " + numero + " ja usado, tentando " + (numero + 1));
        numero += 1;
        continue;
      }
      break;
    }

    res.status(ultima.status === 201 ? 400 : ultima.status).json({
      ok: false,
      ambiente,
      status: ultima.status,
      erros: (ultima.body && ultima.body.erros) || [],
      retorno: ultima.body,
    });
  } catch (e) {
    res.status(500).json({ ok: false, erro: e.message });
  }
});

async function consultarDps(req, res) {
  try {
    const fonte = { ...(req.query || {}), ...(req.body || {}) };
    const ambiente = Object.keys(AMBIENTES).includes(fonte.ambiente) ? fonte.ambiente : "producao";
    const cert = certDoPedido(fonte.certificado);
    const id = String(fonte.id_dps || fonte.idDps || fonte.id || (req.params && req.params.id) || "").replace(/^DPS/, "");
    const r = await chamar(ambiente, "GET", `/dps/${id}`, null, cert);
    if (r.status === 200 && r.body && r.body.chaveAcesso) {
      const nota = await chamar(ambiente, "GET", `/nfse/${r.body.chaveAcesso}`, null, cert);
      const xmlNota = nota.body && nota.body.nfseXmlGZipB64
        ? zlib.gunzipSync(Buffer.from(nota.body.nfseXmlGZipB64, "base64")).toString("utf8")
        : null;
      return res.json({ ok: true, existe: true, chave_acesso: r.body.chaveAcesso, processado_em: r.body.dataHoraProcessamento, xml_nota: xmlNota });
    }
    res.json({ ok: true, existe: false, retorno: r.body });
  } catch (e) {
    res.status(500).json({ ok: false, erro: e.message });
  }
}

app.get("/nfse/dps/:id", consultarDps);
app.post("/nfse/dps/consulta", consultarDps);

app.get("/nfse/:chave", async (req, res) => {
  try {
    const { ambiente = "restrita" } = req.query;
    const cert = certDoPedido(req.query);
    const r = await chamar(ambiente, "GET", `/nfse/${req.params.chave}`, null, cert);
    res.status(r.status).json(r.body);
  } catch (e) {
    res.status(500).json({ ok: false, erro: e.message });
  }
});


/* ------------------------------------------------------------------ */
/* DANFSe em PDF (A4) gerado a partir do XML autorizado               */
/* ------------------------------------------------------------------ */
const LOGO_PNG_B64 = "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";

function campo(xml, tag) {
  const m = xml.match(new RegExp("<" + tag + "[^>]*>([\\s\\S]*?)</" + tag + ">"));
  return m ? m[1].trim() : "";
}
function bloco(xml, tag) {
  const m = xml.match(new RegExp("<" + tag + "[^>]*>([\\s\\S]*?)</" + tag + ">"));
  return m ? m[1] : "";
}
function fmtCnpj(v) {
  const d = soDigitos(v);
  return d.length === 14 ? d.replace(/^(\d{2})(\d{3})(\d{3})(\d{4})(\d{2})$/, "$1.$2.$3/$4-$5") : v;
}
function fmtCpf(v) {
  const d = soDigitos(v);
  return d.length === 11 ? d.replace(/^(\d{3})(\d{3})(\d{3})(\d{2})$/, "$1.$2.$3-$4") : v;
}
function fmtCep(v) {
  const d = soDigitos(v);
  return d.length === 8 ? d.slice(0, 5) + "-" + d.slice(5) : v;
}
function fmtDataHora(iso) {
  if (!iso) return "";
  const m = String(iso).match(/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/);
  return m ? `${m[3]}/${m[2]}/${m[1]} às ${m[4]}:${m[5]}` : iso;
}
function fmtMoeda(v) {
  const n = Number(v || 0);
  return "R$ " + n.toFixed(2).replace(".", ",").replace(/\B(?=(\d{3})+(?!\d))/g, ".");
}
function fmtChave(chave) {
  return chave.replace(/(.{4})/g, "$1 ").trim();
}

function desenharDanfse(doc, d) {
  const W = doc.page.width, H = doc.page.height;
  const M = 28, CW = W - M * 2;
  const INK = "#000000", GREY = "#444444", LINE = "#000000", LIGHT = "#EEEEEE";
  let y = M;

  function caixa(x, yy, w, h, titulo) {
    doc.rect(x, yy, w, h).lineWidth(0.7).strokeColor(LINE).stroke();
    if (titulo) {
      doc.rect(x, yy, w, 11).fill(LIGHT);
      doc.rect(x, yy, w, 11).lineWidth(0.7).strokeColor(LINE).stroke();
      doc.fillColor(INK).font("Helvetica-Bold").fontSize(6).text(titulo.toUpperCase(), x + 3, yy + 3.5, { characterSpacing: 0.4, width: w - 6 });
    }
  }
  function par(x, yy, w, rotulo, valor, larguraValor) {
    doc.fillColor(GREY).font("Helvetica").fontSize(5.2).text(rotulo, x + 3, yy, { width: w - 6 });
    doc.fillColor(INK).font("Helvetica").fontSize(6.8).text(valor || "-", x + 3, yy + 6, { width: (larguraValor || w) - 6, ellipsis: true });
  }
  function secao(t) {
    doc.fillColor(INK).font("Helvetica-Bold").fontSize(6.4).text(t.toUpperCase(), M, y, { characterSpacing: 0.6 });
    y += 8;
    doc.moveTo(M, y).lineTo(M + CW, y).lineWidth(0.8).strokeColor(INK).stroke();
    y += 5;
  }

  // ---------- cabecalho oficial ----------
  doc.rect(M, y, CW, 34).lineWidth(0.8).strokeColor(LINE).stroke();
  doc.fillColor(INK).font("Helvetica-Bold").fontSize(11).text("DANFSE", M + 5, y + 5);
  doc.font("Helvetica").fontSize(5.6).text("DOCUMENTO AUXILIAR DA NOTA FISCAL DE SERVIÇO ELETRÔNICA", M + 5, y + 17, { width: 250 });
  doc.font("Helvetica-Bold").fontSize(5.6).text("NFS-e", M + 5, y + 25);
  doc.font("Helvetica").fontSize(5.6).text(`Número ${d.nNFSe || "-"}   Série ${d.serie || "1"}`, M + 28, y + 25);

  doc.font("Helvetica").fontSize(5.4).text("MUNICÍPIO", M + 262, y + 4, { width: 130 });
  doc.font("Helvetica-Bold").fontSize(7).text(`${d.xLocEmi || "-"} / ${d.emitUf || "MG"}`, M + 262, y + 9, { width: 130 });
  doc.font("Helvetica").fontSize(5.4).text("AMBIENTE", M + 262, y + 18, { width: 60 });
  doc.font("Helvetica-Bold").fontSize(6).text("PRODUÇÃO", M + 262, y + 23, { width: 60 });
  doc.font("Helvetica").fontSize(5.4).text("SITUAÇÃO", M + 320, y + 18, { width: 70 });
  doc.font("Helvetica-Bold").fontSize(6).text(["100","101","107"].includes(String(d.cStat)) ? "AUTORIZADA" : (d.cStat ? `cStat ${d.cStat}` : "AUTORIZADA"), M + 320, y + 23, { width: 70 });

  // QR Code de consulta publica
  if (d.qrBuf) {
    try { doc.image(d.qrBuf, M + CW - 36, y + 3, { width: 28, height: 28 }); } catch (e) {}
  }
  y += 38;

  // chave de acesso
  doc.rect(M, y, CW, 15).lineWidth(0.8).strokeColor(LINE).stroke();
  doc.fillColor(GREY).font("Helvetica").fontSize(5.2).text("CHAVE DE ACESSO DA NFS-e", M + 3, y + 2, { characterSpacing: 0.4 });
  doc.fillColor(INK).font("Courier-Bold").fontSize(7.4).text(fmtChave(d.chave), M + 3, y + 7, { characterSpacing: 0.2 });
  doc.fillColor(GREY).font("Helvetica").fontSize(5).text("Consulte a autenticidade em www.nfse.gov.br/consultapublica", M + CW - 150, y + 3, { width: 147, align: "right" });
  y += 19;

  // ---------- prestador ----------
  secao("Prestador de serviços");
  caixa(M, y, CW, 30);
  par(M + 3, y + 3, CW * 0.55, "Razão social / Nome", d.emitNome);
  par(M + CW * 0.57, y + 3, CW * 0.2, "CNPJ", fmtCnpj(d.emitCnpj));
  par(M + CW * 0.78, y + 3, CW * 0.2, "Inscrição municipal", d.emitIM || "Não informada");
  par(M + 3, y + 17, CW * 0.55, "Endereço", `${d.emitLgr || ""}, ${d.emitNro || ""} - ${d.emitBairro || ""}`);
  par(M + CW * 0.57, y + 17, CW * 0.2, "Município / UF", `${d.emitMun || "-"} / ${d.emitUf || "MG"}`);
  par(M + CW * 0.78, y + 17, CW * 0.2, "CEP", fmtCep(d.emitCep));
  y += 34;

  // ---------- tomador ----------
  secao("Tomador de serviços");
  caixa(M, y, CW, 30);
  par(M + 3, y + 3, CW * 0.55, "Nome / Razão social", d.tomaNome || "Consumidor não identificado");
  par(M + CW * 0.57, y + 3, CW * 0.4, "CPF / CNPJ", d.tomaDoc ? fmtCpf(d.tomaDoc) : "Não informado");
  par(M + 3, y + 17, CW * 0.55, "Endereço", d.tomaEnd || "Não informado");
  par(M + CW * 0.57, y + 17, CW * 0.2, "Município / UF", d.tomaMun || "-");
  par(M + CW * 0.78, y + 17, CW * 0.2, "E-mail", d.tomaEmail || "Não informado");
  y += 34;

  // ---------- servico ----------
  secao("Serviço prestado");
  caixa(M, y, CW, 38);
  par(M + 3, y + 3, CW * 0.28, "Código de tributação nacional", d.cTribNac || "-");
  par(M + CW * 0.3, y + 3, CW * 0.22, "Competência", d.dCompet || "-");
  par(M + CW * 0.53, y + 3, CW * 0.45, "Local da prestação", `${d.xLocPrestacao || d.xLocEmi || "-"} / ${d.emitUf || "MG"}`);
  par(M + 3, y + 17, CW * 0.94, "Discriminação dos serviços", d.xDescServ || "-");
  doc.fillColor(GREY).font("Helvetica").fontSize(5.2).text("Tributos aproximados (Lei 12.741/2012): conforme informado pelo prestador", M + 3, y + 30, { width: CW - 6 });
  y += 42;

  // ---------- valores ----------
  secao("Valores e tributação");
  const linhas = [
    ["Valor do serviço", fmtMoeda(d.vServ)],
    ["Deduções / descontos", fmtMoeda(0)],
    ["Base de cálculo", fmtMoeda(d.vServ)],
    ["ISS", d.issRetido ? "Retido na fonte" : "Não retido"],
    ["Valor líquido da NFS-e", fmtMoeda(d.vLiq || d.vServ)],
  ];
  const hTot = linhas.length * 11 + 4;
  caixa(M, y, CW * 0.6, hTot);
  let yy = y + 3;
  linhas.forEach(([k, v], i) => {
    const ultima = i === linhas.length - 1;
    doc.fillColor(GREY).font("Helvetica").fontSize(6).text(k, M + 3, yy, { width: CW * 0.4 });
    doc.fillColor(INK).font(ultima ? "Helvetica-Bold" : "Helvetica").fontSize(ultima ? 7.4 : 6.8).text(v, M + CW * 0.4, yy - (ultima ? 1 : 0), { width: CW * 0.2 - 6, align: "right" });
    yy += 11;
  });
  caixa(M + CW * 0.62, y, CW * 0.38, hTot, "Totais");
  par(M + CW * 0.62 + 3, y + 14, CW * 0.38, "Valor total da NFS-e", fmtMoeda(d.vLiq || d.vServ));
  par(M + CW * 0.62 + 3, y + 30, CW * 0.38, "Data de emissão", fmtDataHora(d.dhEmi));
  y += hTot + 6;

  // ---------- rodape ----------
  const fy = H - 52;
  doc.moveTo(M, fy).lineTo(M + CW, fy).lineWidth(0.7).strokeColor(INK).stroke();
  doc.fillColor(GREY).font("Helvetica").fontSize(5.2).text(
    "Documento gerado eletronicamente pelo padrão nacional da NFS-e (Sefin Nacional). A autenticidade pode ser confirmada informando a chave de acesso no portal www.nfse.gov.br.",
    M, fy + 4, { width: CW - 90 });
  doc.fillColor(GREY).font("Helvetica").fontSize(5.2).text(
    `Processada em ${fmtDataHora(d.dhProc)} · nDFSe ${d.nDFSe || "-"}`, M, fy + 16, { width: CW - 90 });
  doc.fillColor(INK).font("Helvetica-Bold").fontSize(5.6).text("Página 1 de 1", M + CW - 80, fy + 4, { width: 80, align: "right" });
}

app.post("/nfse/xml", async (req, res) => {
  try {
    const { ambiente = "producao", chave } = req.body || {};
    if (!chave) return res.status(400).json({ ok: false, erro: "chave obrigatoria" });
    const cert = certDoPedido((req.body || {}).certificado || req.body || {});
    const r = await chamar(ambiente, "GET", `/nfse/${chave}`, null, cert);
    const corpo = r.body || {};
    if (!corpo.nfseXmlGZipB64) {
      return res.status(r.status && r.status >= 400 ? r.status : 502).json({ ok: false, erro: "nota nao encontrada na Sefin", retorno: corpo });
    }
    const xml = zlib.gunzipSync(Buffer.from(corpo.nfseXmlGZipB64, "base64")).toString("utf-8");
    res.setHeader("Content-Type", "application/xml; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="NFS-e-${chave}.xml"`);
    res.send(xml);
  } catch (e) {
    res.status(500).json({ ok: false, erro: e.message });
  }
});

app.post("/nfse/pdf", async (req, res) => {
  try {
    const { ambiente = "producao", chave } = req.body || {};
    if (!chave) return res.status(400).json({ ok: false, erro: "chave obrigatoria" });
    const cert = certDoPedido((req.body || {}).certificado || req.body || {});
    const r = await chamar(ambiente, "GET", `/nfse/${chave}`, null, cert);
    const corpo = r.body || {};
    if (!corpo.nfseXmlGZipB64) {
      return res.status(r.status && r.status >= 400 ? r.status : 502).json({ ok: false, erro: "nota nao encontrada na Sefin", retorno: corpo });
    }
    const xml = zlib.gunzipSync(Buffer.from(corpo.nfseXmlGZipB64, "base64")).toString("utf-8");
    const emit = bloco(xml, "emit");
    const toma = bloco(xml, "toma");
    const valores = bloco(bloco(xml, "infDPS"), "valores");
    const dados = {
      chave: corpo.chaveAcesso || chave,
      nNFSe: campo(xml, "nNFSe"),
      serie: campo(bloco(xml, "infDPS"), "serie"),
      nDFSe: campo(xml, "nDFSe"),
      cStat: campo(xml, "cStat"),
      dhEmi: campo(bloco(xml, "infDPS"), "dhEmi"),
      dhProc: campo(xml, "dhProc"),
      dCompet: (campo(bloco(xml, "infDPS"), "dCompet") || "").split("-").reverse().slice(1).join("/") || "",
      xLocEmi: campo(xml, "xLocEmi"),
      xLocPrestacao: campo(xml, "xLocPrestacao"),
      xLocIncid: campo(xml, "xLocIncid"),
      emitNome: campo(emit, "xNome"),
      emitCnpj: campo(emit, "CNPJ"),
      emitLgr: campo(emit, "xLgr"),
      emitNro: campo(emit, "nro"),
      emitBairro: campo(emit, "xBairro"),
      emitMun: campo(emit, "xMun") || campo(xml, "xLocEmi"),
      emitUf: campo(emit, "UF") || "MG",
      emitCep: campo(emit, "CEP"),
      tomaNome: campo(toma, "xNome"),
      tomaDoc: campo(toma, "CPF") || campo(toma, "CNPJ"),
      cTribNac: campo(bloco(xml, "cServ"), "cTribNac"),
      xDescServ: campo(bloco(xml, "cServ"), "xDescServ"),
      vServ: campo(bloco(valores, "vServPrest"), "vServ"),
      vLiq: campo(campo(xml, "valores") ? bloco(xml, "valores") : "", "vLiq"),
      issRetido: (campo(bloco(xml, "tribMun"), "tpRetISSQN") || "1") !== "1",
    };
    try {
      if (QRCode) {
        dados.qrBuf = await QRCode.toBuffer(`https://www.nfse.gov.br/consultapublica?chave=${dados.chave || chave}`, { margin: 0, width: 160 });
      }
    } catch (e) {}
    const doc = new PDFDocument({ size: "A4", margin: 0, info: { Title: `DANFSe NFS-e ${dados.nNFSe}`, Author: "NFS-e Nacional" } });
    res.setHeader("Content-Type", "application/pdf");
    res.setHeader("Content-Disposition", `inline; filename="DANFSe-NFSe-${dados.nNFSe || chave}.pdf"`);
    doc.pipe(res);
    desenharDanfse(doc, dados);
    doc.end();
  } catch (e) {
    res.status(500).json({ ok: false, erro: e.message });
  }
});

function agoraComFuso() {
  const d = new Date(Date.now() - 3 * 3600 * 1000);
  return d.toISOString().slice(0, 19) + "-03:00";
}

/* evento de cancelamento no leiaute 1.02: Id = PRE + chave + 101101,
   dados do evento no grupo e101101, assinatura sobre o infPedReg */
function montarEventoCancelamento(chave, cert, motivo, codigoMotivo) {
  const id = "PRE" + chave + "101101";
  const inf =
    `<infPedReg Id="${id}">` +
    `<tpAmb>1</tpAmb>` +
    `<verAplic>MarkesFiscal_1.3.5</verAplic>` +
    `<dhEvento>${agoraComFuso()}</dhEvento>` +
    `<CNPJAutor>${cert.cnpj}</CNPJAutor>` +
    `<chNFSe>${chave}</chNFSe>` +
    `<e101101><xDesc>Cancelamento de NFS-e</xDesc>` +
    `<cMotivo>${codigoMotivo}</cMotivo>` +
    `<xMotivo>${esc(motivo)}</xMotivo></e101101>` +
    `</infPedReg>`;

  const infCanon = `<infPedReg xmlns="${NS_NFSE}"${inf.slice("<infPedReg".length)}`;
  const digest = crypto.createHash("sha256").update(infCanon, "utf8").digest("base64");
  const signedInfo =
    `<SignedInfo xmlns="${DS}">` +
    `<CanonicalizationMethod Algorithm="${C14N}"></CanonicalizationMethod>` +
    `<SignatureMethod Algorithm="${RSA_SHA256}"></SignatureMethod>` +
    `<Reference URI="#${id}">` +
    `<Transforms><Transform Algorithm="${ENVELOPED}"></Transform>` +
    `<Transform Algorithm="${C14N}"></Transform></Transforms>` +
    `<DigestMethod Algorithm="${SHA256}"></DigestMethod>` +
    `<DigestValue>${digest}</DigestValue></Reference></SignedInfo>`;
  const assinatura = crypto.createSign("RSA-SHA256").update(signedInfo, "utf8").sign(cert.chavePem, "base64");
  const bloco =
    `<Signature xmlns="${DS}">${signedInfo}` +
    `<SignatureValue>${assinatura}</SignatureValue>` +
    `<KeyInfo><X509Data><X509Certificate>${cert.certDerB64}</X509Certificate></X509Data></KeyInfo></Signature>`;

  return `<?xml version="1.0" encoding="UTF-8"?><pedRegEvento xmlns="${NS_NFSE}" versao="1.02">${inf}${bloco}</pedRegEvento>`;
}

app.post("/nfse/cancelar", async (req, res) => {
  try {
    const { ambiente = "producao", chave, motivo, codigo_motivo = "1" } = req.body || {};
    const cert = certDoPedido(req.body.certificado);
    const texto = String(motivo || "").trim();
    if (texto.length < 15) {
      return res.status(400).json({ ok: false, erro: "o motivo do cancelamento precisa ter pelo menos 15 caracteres" });
    }
    const xml = montarEventoCancelamento(chave, cert, texto, String(codigo_motivo));
    const pacote = zlib.gzipSync(Buffer.from(xml, "utf8")).toString("base64");
    const r = await chamar(ambiente, "POST", `/nfse/${chave}/eventos`, { pedidoRegistroEventoXmlGZipB64: pacote }, cert);
    const corpo = r.body || {};
    const aceito = r.status >= 200 && r.status < 300;
    let xmlEvento = null;
    if (aceito && corpo.eventoXmlGZipB64) {
      try { xmlEvento = zlib.gunzipSync(Buffer.from(corpo.eventoXmlGZipB64, "base64")).toString("utf8"); } catch (e) {}
    }
    res.status(r.status).json({ ok: aceito, chave, ambiente, evento: xmlEvento, retorno: corpo });
  } catch (e) {
    res.status(500).json({ ok: false, erro: e.message });
  }
});

app.get("/parametros/:ibge", async (req, res) => {
  try {
    const { ambiente = "restrita" } = req.query;
    const cert = certDoPedido(req.query);
    const r = await chamar(ambiente, "GET", `/ParametrosMunicipais?codigoMunicipio=${req.params.ibge}`, null, cert);
    res.status(r.status).json(r.body);
  } catch (e) {
    res.status(500).json({ ok: false, erro: e.message });
  }
});

const PORT = process.env.PORT || 8090;
app.listen(PORT, () => console.log(`markes-fiscal-gateway ouvindo na porta ${PORT}`));
