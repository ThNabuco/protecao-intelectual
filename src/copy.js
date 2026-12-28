export const DISCLAIMER =
  "O nome Proteção Intelectual é o nome da empresa e do serviço. Ele não significa, por si só, que um direito esteja reconhecido, nem substitui registro em órgão público.";

export function termsText(config) {
  if (config.isDemo) {
    return "Ao criar a conta, você aceita os termos desta demonstração: os dados são fictícios, as integrações de carimbo, assinatura e envio estão simuladas, e nenhum envio real é feito.";
  }
  return "Ao criar a conta, você aceita os termos de uso deste ambiente privado. Enquanto não houver credencial real, as integrações de carimbo, assinatura e envio permanecem simuladas, e nenhum envio real é feito.";
}

export function fileKeepNote() {
  return "Ao registrar, você escolhe: guardar o arquivo original no cofre, além do hash, ou registrar só o hash. O cofre gera o SHA-256 de cada novo item e registra quem acessa a obra.";
}

export function signatureNote(simulated = true) {
  if (simulated) {
    return "Assinatura simulada. A integração real com as plataformas de assinatura ainda não está ligada. A forma da assinatura no serviço real ainda não está confirmada.";
  }
  return "A forma da assinatura ainda não está confirmada nesta versão.";
}

export function timestampNote(simulated = true) {
  if (simulated) {
    return "Carimbo ICP-Brasil, simulado nesta versão, com token e cadeia conferíveis.";
  }
  return "Carimbo ICP-Brasil, com token e cadeia conferíveis.";
}

export function uploadNote() {
  return "Os arquivos passam por verificação de tipo, tamanho e conteúdo, e arquivos perigosos são recusados. A varredura com antivírus real ainda não entra nesta versão.";
}

export const PLANS_NOTE =
  "Planos e pagamento aguardam decisão do Thiago. Esta área não mostra preço, não escolhe provedor e não faz cobrança.";

export const RECOVERY_NOTE =
  "O pedido de recuperação fica registrado. A recuperação ainda não redefine a senha, porque o envio de e-mail não está ligado.";

export const CATEGORIES = [
  "Texto",
  "Imagem",
  "Áudio",
  "Vídeo",
  "Marca",
  "Software",
  "Outro",
];

export const FORBIDDEN_UI = [
  "validade jurídica",
  "validade juridica",
  "laudo",
  "inviolável",
  "inviolavel",
  "autoria",
  "titularidade",
  "primeiro registro",
  "garante",
  "stj validou",
  "dossiê",
  "dossie",
  "cartório",
  "cartorio",
  "fé pública",
  "fe publica",
  "blindada",
  "bry",
];
